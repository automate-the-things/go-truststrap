// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssec

import "time"

// The hard limits of one lookup. Each is a compiled-in constant: no setting
// raises one. A lookup that reaches one stops and is indeterminate, with the
// limit named.
const (
	// maxLookupTime bounds the wall-clock time of one lookup.
	maxLookupTime = 10 * time.Second
	// queryTimeout bounds one query to one server address.
	queryTimeout = 2 * time.Second
	// maxQueries bounds the queries one lookup sends, in all, the queries
	// that resolve a server's own name included.
	maxQueries = 64
	// maxDelegations bounds the zone cuts one lookup follows, in all: those
	// on the way to a CNAME target or to a server's own name, and those
	// found inside one server's answers, included.
	maxDelegations = 16
	// maxRedirections bounds the CNAME records one lookup follows, in all,
	// those followed to resolve a server's own name included.
	maxRedirections = 8
	// maxServersPerZone bounds the name servers tried for one zone. A zone
	// with more, none of which answered within the bound, reaches the limit.
	maxServersPerZone = 6
	// maxAddrsPerServer bounds the addresses tried for one name server, as
	// maxServersPerZone does the servers.
	maxAddrsPerServer = 4
	// maxServerDepth bounds the nesting of resolving a server's own name
	// when a referral carries no address for it.
	maxServerDepth = 2
	// maxKeysPerZone bounds the keys in one zone's key set, and the DS
	// records that name them.
	maxKeysPerZone = 16
	// maxKeyTagCollisions bounds the keys of one zone that share an
	// algorithm and a key tag, each of which a signature may be tried with.
	maxKeyTagCollisions = 4
	// maxSignatureChecks bounds the signatures one lookup checks, in all.
	maxSignatureChecks = 128
	// maxNSEC3Work bounds the SHA-1 runs one lookup spends on NSEC3
	// records, in all: each name hashed costs one run and one more per
	// iteration the zone asks for.
	maxNSEC3Work = 8192
	// udpSize is the EDNS0 UDP payload size the resolver offers.
	udpSize = 1232
)

// The limit names a LimitError carries.
const (
	limitTime            = "time"
	limitQueries         = "queries"
	limitDelegations     = "delegations"
	limitRedirections    = "redirections"
	limitServers         = "servers"
	limitServerAddrs     = "server addresses"
	limitServerDepth     = "server name depth"
	limitKeys            = "keys"
	limitKeyTags         = "key tag collisions"
	limitSignatureChecks = "signature checks"
	limitNSEC3           = "NSEC3 work"
)
