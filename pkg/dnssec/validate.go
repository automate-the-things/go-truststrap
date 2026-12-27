// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Status is the typed result of a validated lookup. The zero value is
// indeterminate, so a result never filled in reads as no answer.
type Status int

// The five results a caller tells apart. DANE accepts only Secure.
const (
	// Indeterminate: the lookup ended without an answer that could
	// be checked, by a timeout, a server failure or a limit.
	Indeterminate Status = iota
	// Secure: the records are validated from the trusted key.
	Secure
	// SecureDenial: the zone proves the name, or the type at the
	// name, does not exist.
	SecureDenial
	// Insecure: a zone above the answer proves that what is below it
	// is unsigned, or signed only with algorithms the resolver does not
	// check.
	Insecure
	// Bogus: validation failed.
	Bogus
)

func (s Status) String() string {
	switch s {
	case Secure:
		return "secure"
	case SecureDenial:
		return "secure denial"
	case Insecure:
		return "insecure"
	case Bogus:
		return "bogus"
	}
	return "indeterminate"
}

// Result is what one validated lookup found: the status a caller decides on, and
// the records only when it may read them.
type Result struct {
	Status Status
	// Name is the Name that answered: the Name asked, or the target of the
	// last CNAME followed.
	Name string
	// Records holds the records asked for, when the status is secure or
	// insecure and the name has them. It is empty for every other status:
	// data that did not validate is never handed out.
	Records []dns.RR
	// Err says why the status is bogus or indeterminate; nil otherwise.
	Err error
}

// Resolver is the validating resolver: the walk, and the check of every
// signature from a trusted key down to the answer. It is what a caller asks
// for every DNS answer that decides trust. It is safe for concurrent use.
type Resolver struct {
	walker *walker
	// policies are the algorithms required of the answers for a name.
	policies policies
	// now is the time signatures are checked at.
	now func() time.Time
}

// New returns a Resolver that starts at anchors and holds the answers for each
// name to its policy, if any. It returns an *AnchorError for an empty set and
// a *PolicyError for a policy it cannot apply.
func New(anchors *AnchorSet, policies ...Policy) (*Resolver, error) {
	p, err := newPolicies(policies)
	if err != nil {
		return nil, err
	}
	r := &Resolver{walker: newWalker(nil), policies: p, now: time.Now}
	if err := r.SetAnchors(anchors); err != nil {
		return nil, err
	}
	return r, nil
}

// SetAnchors replaces the resolver's anchors, for a caller whose keys change
// while it runs. A lookup that is running keeps the set it started with. An
// empty set is an *AnchorError and leaves the old one in place.
func (v *Resolver) SetAnchors(anchors *AnchorSet) error {
	if anchors == nil || anchors.byName["."] == nil {
		return &AnchorError{Err: errors.New("the set is empty")}
	}
	v.walker.anchors.Store(anchors)
	return nil
}

// checks is what every check of a signature in one lookup shares.
type checks struct {
	// st counts the work of the lookup.
	st *lookupState
	// at is the time signatures are checked at.
	at time.Time
	// required are the algorithms that must each sign a record set; when
	// empty one valid signature is enough.
	required []string
}

// validation is one lookup being validated: the work it has spent and what
// it has learned of each zone. Both live for that lookup only.
type validation struct {
	*Resolver
	checks
	zones map[string]zoneTrust
	// asked are the algorithms the policy of the name asked requires.
	asked []string
	// insecure is true once a link of the lookup was found insecure.
	insecure bool
}

// zoneTrust is what the chain says of a zone: its validated keys, or none
// when the zone is insecure.
type zoneTrust struct {
	keys []*dns.DNSKEY
}

func (z zoneTrust) secure() bool { return len(z.keys) > 0 }

// Lookup resolves qname and qtype and validates the answer. The error is
// only for a question that cannot be asked; every other outcome is in the
// result.
func (v *Resolver) Lookup(ctx context.Context, qname string, qtype uint16) (*Result, error) {
	if _, ok := dns.IsDomainName(qname); !ok || qname == "" {
		return nil, fmt.Errorf("dnssec: %q is not a domain name", qname)
	}
	if !dataType(qtype) {
		return nil, fmt.Errorf("dnssec: type %d has no record set that can be validated", qtype)
	}
	qname = dns.CanonicalName(qname)
	ctx, cancel := context.WithTimeoutCause(ctx, v.walker.lookupTime, &LimitError{Limit: limitTime})
	defer cancel()

	s := &validation{Resolver: v, checks: checks{st: &lookupState{ctx: ctx, anchors: v.walker.anchors.Load()}, at: v.now()}, zones: map[string]zoneTrust{}, asked: v.policies.required(qname)}
	s.st.wildcardNS = s.wildcardNS
	res, err := v.walker.resolve(ctx, s.st, qname, qtype, func(res *walkResult, cname *dns.CNAME) error {
		return s.link(ctx, res, cname)
	})
	// Time that ran out comes before anything found, right or wrong.
	if ended := lookupEnded(ctx); ended != nil && !errors.Is(err, errLookupDone) {
		err = ended
	}
	question := qname + " " + dns.TypeToString[qtype]
	var limit *LimitError
	switch {
	case errors.Is(err, ErrBogus) && !errors.As(err, &limit):
		// A proof that failed because a limit was reached is not bogus: what
		// was left unread may have held it.
		return &Result{Status: Bogus, Name: qname, Err: fmt.Errorf("lookup of %s: %w", question, err)}, nil
	case err != nil:
		return &Result{Name: qname, Err: &indeterminateError{reason: "lookup of " + question, err: err}}, nil
	}
	out := &Result{Name: res.name, Records: res.answer}
	switch {
	case s.insecure:
		out.Status = Insecure
	case len(res.answer) > 0:
		out.Status = Secure
	default:
		out.Status = SecureDenial
	}
	return out, nil
}

// dataType reports whether t is a type of data records a zone signs: not
// RRSIG, nor a type that stands only in a question or a message.
func dataType(t uint16) bool {
	return t != dns.TypeNone && t != dns.TypeOPT && t != dns.TypeRRSIG && (t < 128 || t > 255)
}

// link validates one walk of a lookup: the chain of trust to the zone that
// answered, then its answer, which is a CNAME record to follow when cname is
// not nil. It marks the lookup insecure when the zone or the answer is.
func (s *validation) link(ctx context.Context, res *walkResult, cname *dns.CNAME) error {
	trust, err := s.chain(ctx, res.trust, res.cuts)
	if err != nil {
		return err
	}
	// The policy of the name asked holds for every record on the way to the
	// answer, and so does the policy of the name each is at.
	c := s.checks
	c.required = slices.Concat(s.asked, s.policies.required(res.name))
	unsigned := bogusf("the policy for %s requires signatures, and the answer is insecure", res.name)
	if !trust.secure() {
		if len(c.required) > 0 {
			return unsigned
		}
		s.insecure = true
		return nil
	}
	zone := res.cuts[len(res.cuts)-1].zone
	var optOut bool
	switch {
	case cname != nil:
		optOut, err = c.redirection(res.msg, zone, trust.keys, cname)
	case len(res.answer) > 0 && res.qtype == dns.TypeCNAME:
		// Any of them may be made from a DNAME record, so each is checked.
		for _, rr := range res.answer {
			if r, ok := rr.(*dns.CNAME); ok && err == nil {
				optOut, err = c.redirection(res.msg, zone, trust.keys, r)
			}
		}
	case len(res.answer) > 0:
		optOut, err = c.positive(res.msg, zone, trust.keys, res.answer)
	case res.rcode == dns.RcodeNameError:
		optOut, err = newDenial(res.msg, zone, trust.keys, c).nameError(res.name)
	default:
		optOut, err = newDenial(res.msg, zone, trust.keys, c).noData(res.name, res.qtype)
	}
	if optOut {
		if err == nil && len(c.required) > 0 {
			return unsigned
		}
		s.insecure = true
	}
	return err
}

// positive validates a record set of an answer. One expanded from a wildcard
// needs the proof that no closer name exists.
func (c checks) positive(msg *dns.Msg, zone string, keys []*dns.DNSKEY, rrset []dns.RR) (optOut bool, err error) {
	sig, err := c.verifySet(rrset, msg.Answer, keys, zone)
	if err != nil {
		return false, err
	}
	owner := dns.CanonicalName(rrset[0].Header().Name)
	if int(sig.Labels) == ownerLabels(owner) {
		return false, nil
	}
	return newDenial(msg, zone, keys, c).noCloser(owner, lastLabels(owner, int(sig.Labels)))
}

// redirection validates a CNAME record. One a server made from a DNAME
// record carries no signature: the DNAME record is validated and the target
// it gives must be the CNAME's.
func (c checks) redirection(msg *dns.Msg, zone string, keys []*dns.DNSKEY, cname *dns.CNAME) (optOut bool, err error) {
	name := dns.CanonicalName(cname.Hdr.Name)
	for _, rr := range msg.Answer {
		d, ok := rr.(*dns.DNAME)
		if !ok || !isIN(rr) {
			continue
		}
		owner := dns.CanonicalName(d.Hdr.Name)
		if owner == name || !dns.IsSubDomain(owner, name) {
			continue
		}
		sig, err := c.verifySet([]dns.RR{d}, msg.Answer, keys, zone)
		if err != nil {
			return false, err
		}
		under := dns.SplitDomainName(name)[:dns.CountLabel(name)-dns.CountLabel(owner)]
		want := strings.Join(under, ".") + "."
		if target := dns.CanonicalName(d.Target); target != "." {
			want += target
		}
		if int(sig.Labels) != ownerLabels(owner) || dns.CanonicalName(cname.Target) != want {
			return false, bogusf("the CNAME record at %s is not the one the DNAME record at %s gives", name, owner)
		}
		return false, nil
	}
	return c.positive(msg, zone, keys, recordsAt(msg, name, dns.TypeCNAME))
}

// chain validates the keys of each zone of cuts, from the zone of anchor down,
// and returns what holds for the last. The zones above the anchor's are not
// asked for a key. Below an insecure zone every zone is
// insecure.
func (s *validation) chain(ctx context.Context, anchor *anchor, cuts []zoneCut) (zoneTrust, error) {
	from := slices.IndexFunc(cuts, func(c zoneCut) bool { return c.zone == anchor.zone })
	if from < 0 {
		return zoneTrust{}, bogusf("a key is named for zone %s, and no server serves that zone", anchor.zone)
	}
	cuts = cuts[from:]
	var trust zoneTrust
	for i, cut := range cuts {
		known, ok := s.zones[cut.zone]
		if !ok {
			var err error
			if i == 0 {
				known, err = s.trusted(ctx, anchor, cut)
			} else {
				known, err = s.delegated(ctx, cuts[i-1], trust.keys, cut)
			}
			if err != nil {
				return zoneTrust{}, err
			}
			s.zones[cut.zone] = known
		}
		if trust = known; !trust.secure() {
			break
		}
	}
	return trust, nil
}

// wildcardNS reports whether the NS records msg holds at name are those of a
// wildcard in the zone the last of cuts serves, by that zone's own proof: its
// key signs them as a wildcard's, and it proves that name does not exist. A
// delegation has neither, as a zone does not sign its NS records (RFC 4035,
// section 2.2). Without the whole proof name stays a cut, so an answer that is
// forged or replayed hides none. So it does where the proof opts out, for an
// unsigned delegation may stand there; below it the answer is insecure, as the
// wildcard's own would be. An error ends the lookup: what could not be checked,
// for want of an answer or in a strict FIPS build, is not a proof that failed.
func (s *validation) wildcardNS(ctx context.Context, anchor *anchor, cuts []zoneCut, name string, msg *dns.Msg) (bool, error) {
	zone := cuts[len(cuts)-1].zone
	// The zone's keys are asked for only when a signature claims to be its.
	if !slices.ContainsFunc(msg.Answer, func(rr dns.RR) bool {
		sig, ok := rr.(*dns.RRSIG)
		return ok && sig.TypeCovered == dns.TypeNS && ownerIs(rr, name) && dns.CanonicalName(sig.SignerName) == zone
	}) {
		return false, nil
	}
	proven, err := func() (bool, error) {
		trust, err := s.chain(ctx, anchor, cuts)
		if err != nil || !trust.secure() {
			return false, err
		}
		sig, err := s.verifySet(recordsAt(msg, name, dns.TypeNS), msg.Answer, trust.keys, zone)
		if err != nil {
			return false, err
		}
		if int(sig.Labels) == ownerLabels(name) {
			// Not expanded: the wildcard's own name, or a delegation the
			// zone signed against the rule.
			return strings.HasPrefix(name, "*."), nil
		}
		optOut, err := newDenial(msg, zone, trust.keys, s.checks).noCloser(name, lastLabels(name, int(sig.Labels)))
		return !optOut, err
	}()
	if err != nil {
		if stopsLookup(err) || !errors.Is(err, ErrBogus) {
			return false, err
		}
		return false, nil //nolint:nilerr // no proof: name stays a cut, and the chain to it says what is wrong
	}
	return proven, nil
}

// trusted validates the keys of the zone the chain starts at: its key set is
// signed by a trusted key.
func (s *validation) trusted(ctx context.Context, anchor *anchor, cut zoneCut) (zoneTrust, error) {
	if len(anchor.keys) == 0 {
		return zoneTrust{}, fmt.Errorf("no trusted key for zone %s", cut.zone)
	}
	if len(anchor.checkable()) == 0 {
		return zoneTrust{}, nil
	}
	set, msg, err := s.keySet(ctx, cut)
	if err != nil {
		return zoneTrust{}, err
	}
	entry, unchecked := entryKeys(set, anchor.checkable())
	if unchecked {
		return zoneTrust{}, nil
	}
	return s.signedKeys(cut.zone, set, entry, msg)
}

// entryKeys returns the keys of set, a zone's keys, that names, the DS and
// DNSKEY records trusted for the zone, name and the resolver checks. A DS
// record of number 254 does not say which algorithm it names; the key it
// matches does. unchecked is true when every one of names matches a key of an
// algorithm the resolver does not check: the zone is insecure. A record that
// matches no key never makes it so.
func entryKeys(set []*dns.DNSKEY, names []dns.RR) (entry []*dns.DNSKEY, unchecked bool) {
	n := 0
	for _, rr := range names {
		for _, k := range set {
			if !namesKey(rr, k) {
				continue
			}
			if !keyChecked(k) {
				n++
				break
			}
			if !slices.Contains(entry, k) {
				entry = append(entry, k)
			}
		}
	}
	return entry, n == len(names)
}

// delegated validates the keys of child, a zone delegated by parent, whose
// validated keys are given. The parent signs the child's DS records, and a
// key one of them names signs the child's key set. A delegation the parent
// proves has no DS record, or whose DS records name only digests or
// algorithms the resolver does not follow, is insecure.
func (s *validation) delegated(ctx context.Context, parent zoneCut, keys []*dns.DNSKEY, child zoneCut) (zoneTrust, error) {
	msg, below, _, err := s.walker.queryZone(ctx, s.st, parent, child.zone, dns.TypeDS)
	if err != nil {
		return zoneTrust{}, err
	}
	if below != "" {
		return zoneTrust{}, fmt.Errorf("zone %s refers its DS question for %s to %s", parent.zone, child.zone, below)
	}
	rrset := recordsAt(msg, child.zone, dns.TypeDS)
	if len(rrset) == 0 {
		return zoneTrust{}, newDenial(msg, parent.zone, keys, s.checks).unsignedDelegation(child.zone)
	}
	sig, err := s.verifySet(rrset, msg.Answer, keys, parent.zone)
	if err != nil {
		return zoneTrust{}, err
	}
	if int(sig.Labels) != ownerLabels(child.zone) {
		// A wildcard's DS records say nothing of a delegation. Where the
		// proof with them opts out, an unsigned one may stand there.
		optOut, err := newDenial(msg, parent.zone, keys, s.checks).noCloser(child.zone, lastLabels(child.zone, int(sig.Labels)))
		if stopsLookup(err) {
			return zoneTrust{}, err
		}
		if optOut {
			return zoneTrust{}, nil
		}
		return zoneTrust{}, bogusf("the DS records of %s are expanded from a wildcard", child.zone)
	}
	var follow []dns.RR
	if len(rrset) > maxKeysPerZone {
		return zoneTrust{}, &LimitError{Limit: limitKeys}
	}
	for _, rr := range rrset {
		if ds, ok := rr.(*dns.DS); ok && dsDigestFollowed(ds.DigestType) && numberChecked(ds.Algorithm) {
			follow = append(follow, ds)
		}
	}
	if len(follow) == 0 {
		return zoneTrust{}, nil
	}

	set, msg, err := s.keySet(ctx, child)
	if err != nil {
		return zoneTrust{}, err
	}
	entry, unchecked := entryKeys(set, follow)
	if unchecked {
		return zoneTrust{}, nil
	}
	return s.signedKeys(child.zone, set, entry, msg)
}

// keySet asks a zone's servers for its keys. A set over the limit on keys, or
// on keys that share a tag, ends the lookup before any of them is used.
func (s *validation) keySet(ctx context.Context, cut zoneCut) ([]*dns.DNSKEY, *dns.Msg, error) {
	msg, _, _, err := s.walker.queryZone(ctx, s.st, cut, cut.zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, nil, err
	}
	var set []*dns.DNSKEY
	for _, rr := range recordsAt(msg, cut.zone, dns.TypeDNSKEY) {
		if k, ok := rr.(*dns.DNSKEY); ok {
			set = append(set, k)
		}
	}
	if len(set) > maxKeysPerZone {
		return nil, nil, &LimitError{Limit: limitKeys}
	}
	type tag struct {
		algorithm uint8
		tag       uint16
	}
	share := map[tag]int{}
	for _, k := range set {
		t := tag{k.Algorithm, k.KeyTag()}
		if share[t]++; share[t] > maxKeyTagCollisions {
			return nil, nil, &LimitError{Limit: limitKeyTags}
		}
	}
	return set, msg, nil
}

// signedKeys returns the keys of a zone that may sign its data, once one of
// entry, the keys trusted from above, signs the whole set.
func (s *validation) signedKeys(zone string, set, entry []*dns.DNSKEY, msg *dns.Msg) (zoneTrust, error) {
	if len(entry) == 0 {
		return zoneTrust{}, bogusf("no key of zone %s is one its parent or a trusted key names", zone)
	}
	if _, err := s.verifySet(recordsAt(msg, zone, dns.TypeDNSKEY), msg.Answer, entry, zone); err != nil {
		return zoneTrust{}, err
	}
	keys := slices.DeleteFunc(slices.Clone(set), func(k *dns.DNSKEY) bool { return zoneKey(k) != nil })
	return zoneTrust{keys: keys}, nil
}

// verifySet checks that one of keys, the keys of zone, signs rrset with a
// signature in from, and returns that signature. When algorithms are required
// each of them must sign it, and no other signature counts. The failure is
// bogus and says why each signature failed; a limit reached, the lookup's time
// included, is that limit, not bogus.
func (c checks) verifySet(rrset, from []dns.RR, keys []*dns.DNSKEY, zone string) (*dns.RRSIG, error) {
	// The search for a key and a signature costs work too, and a denial makes it
	// once for each of its records.
	if err := lookupEnded(c.st.ctx); err != nil {
		return nil, err
	}
	h := rrset[0].Header()
	owner := dns.CanonicalName(h.Name)
	missing := slices.Clone(c.required)
	var valid *dns.RRSIG
	var failed error
	for _, rr := range from {
		sig, ok := rr.(*dns.RRSIG)
		if !ok || sig.TypeCovered != h.Rrtype || !isIN(rr) || !ownerIs(rr, owner) ||
			dns.CanonicalName(sig.SignerName) != zone {
			continue
		}
		for _, k := range keys {
			if k.Algorithm != sig.Algorithm || k.KeyTag() != sig.KeyTag {
				continue
			}
			name := algorithmName(k)
			if len(c.required) > 0 && !slices.Contains(missing, name) {
				continue
			}
			if err := c.st.spendSignature(); err != nil {
				return nil, err
			}
			err := verifyRRSIG(sig, k, rrset, c.at)
			if err == nil && valid != nil && valid.Labels != sig.Labels {
				err = fmt.Errorf("the signatures by tags %d and %d are over different owners", valid.KeyTag, sig.KeyTag)
			}
			if err != nil {
				failed = errors.Join(failed, err)
				continue
			}
			valid = sig
			missing = slices.DeleteFunc(missing, func(m string) bool { return m == name })
			if len(missing) == 0 {
				return valid, nil
			}
		}
	}
	if len(missing) > 0 {
		failed = errors.Join(fmt.Errorf("no valid signature of the required %s", strings.Join(missing, ", ")), failed)
	}
	if failed == nil {
		failed = errors.New("no signature by a key of the zone")
	}
	return nil, bogusf("%s %s in zone %s: %w", owner, dns.TypeToString[h.Rrtype], zone, failed)
}
