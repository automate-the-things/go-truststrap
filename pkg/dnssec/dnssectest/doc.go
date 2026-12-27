// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package dnssectest is a test zone tree for a DNSSEC-validating resolver:
// authoritative servers on loopback with a test root and zones that are signed,
// unsigned, forged, missing a name or missing a signature. It is for tests and
// holds no part of the resolver; no production code imports it.
//
// Start starts a Tree, signed with one key of each algorithm it is given, and
// Tree.Anchor returns the keys and the servers of a zone as values. The type
// converts to the resolver's own:
//
//	tree := dnssectest.Start(t, dnssectest.Algorithms()[0])
//	anchors, err := dnssec.NewAnchorSet(dnssec.Anchor(tree.Anchor(".")))
//
// The keys are made when the tree starts and are written nowhere. The servers
// listen on addresses of 127.0.0.0/8, on a free port, and stop with the test.
//
// The rest of the package is what the tree is built from, for a test that needs
// a zone, a server or a forged answer the tree does not have. It signs with the
// canonical form of github.com/miekg/dns and not with the resolver's, so a
// mistake there is not made twice.
package dnssectest
