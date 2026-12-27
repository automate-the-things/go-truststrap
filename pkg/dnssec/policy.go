// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import (
	"errors"
	"fmt"
	"slices"

	"github.com/miekg/dns"
)

// Policy is what a caller requires of the answers for a name beyond a valid
// signature. A caller needs it for a zone signed with two algorithms, so that
// breaking one of them is not enough to forge an answer.
type Policy struct {
	// Name is the name the policy is for, and every name under it. Of the
	// policies at or above a name the longest one applies, alone.
	Name string
	// Algorithms are the algorithms a valid answer must carry, each by the
	// name Algorithms gives it. An answer is secure only with a valid
	// signature of every one, and bogus without.
	Algorithms []string
}

// PolicyError is a policy that cannot be applied. A caller needs its type to
// tell a wrong configuration from a failed lookup: no lookup runs with such a
// policy.
type PolicyError struct {
	// Name is the policy's name.
	Name string
	// Err says what is wrong.
	Err error
}

func (e *PolicyError) Error() string { return fmt.Sprintf("dnssec: policy %q: %v", e.Name, e.Err) }

// Unwrap returns the cause.
func (e *PolicyError) Unwrap() error { return e.Err }

// Algorithm is one entry of the algorithm table. A caller needs it to name an
// algorithm in a Policy and to know which keys a zone may be signed with.
type Algorithm struct {
	// Name is the algorithm's name, as a Policy lists it.
	Name string
	// Number is the DNSSEC algorithm number.
	Number uint8
	// OID is the object identifier that tells apart the algorithms of
	// number 254; empty for every other number.
	OID string
	// FIPS is false for an algorithm that is not checked under
	// GODEBUG=fips140=only.
	FIPS bool
}

// Algorithms returns the table of the algorithms the resolver checks. A zone
// signed only with any other is insecure.
func Algorithms() []Algorithm {
	out := make([]Algorithm, 0, len(sigAlgorithms))
	for _, a := range sigAlgorithms {
		e := Algorithm{Name: a.name, Number: a.number, FIPS: a.fipsOnly}
		if a.oid != nil {
			e.OID = a.oid.String()
		}
		out = append(out, e)
	}
	return out
}

// policies are the required algorithms of each name with a policy.
type policies map[string][]string

func newPolicies(in []Policy) (policies, error) {
	out := policies{}
	for _, p := range in {
		fail := func(err error) (policies, error) { return nil, &PolicyError{Name: p.Name, Err: err} }
		if _, ok := dns.IsDomainName(p.Name); !ok || p.Name == "" {
			return fail(errors.New("the name is not a domain name"))
		}
		name := dns.CanonicalName(p.Name)
		if out[name] != nil {
			return fail(errors.New("the name is given twice"))
		}
		if len(p.Algorithms) == 0 {
			return fail(errors.New("no algorithm given"))
		}
		for _, want := range p.Algorithms {
			i := slices.IndexFunc(sigAlgorithms, func(a sigAlgorithm) bool { return a.name == want })
			if i < 0 || (!sigAlgorithms[i].fipsOnly && strictFIPS()) {
				return fail(fmt.Errorf("%w: %q", errUncheckedAlgorithm, want))
			}
		}
		out[name] = slices.Clone(p.Algorithms)
	}
	return out, nil
}

// required returns the algorithms an answer for name must carry; none when no
// policy is at or above it.
func (p policies) required(name string) []string {
	for ; ; name = parentName(name) {
		if algs := p[name]; algs != nil || name == "." {
			return algs
		}
	}
}
