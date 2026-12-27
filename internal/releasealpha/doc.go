// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package releasealpha holds the tests for the vendored release-alpha recipe, as
// this repository's Makefile includes and wires it. It has no code of its own;
// the recipe under test is make/release-alpha.mk.
//
// Run: make test-release-alpha (or `go test ./internal/releasealpha/`). `make
// test` runs it too. It needs make and git, and fails without them.
//
// WHY THIS EXISTS. release-alpha publishes a tag, and a published tag is never
// moved and never deleted, so "I ran it once and it worked" is not enough. The
// cases cover what a regression would actually cost: a guard that writes VERSION
// or cuts a tag before it refuses, a remote lookup that takes an unreachable
// remote for an absent tag, a release input that make or the shell executes, a
// lightweight tag, a git write that bypasses the AGENT_GIT wrapper, and a push
// that publishes refs nobody asked for.
//
// WHAT IS UNDER TEST. The recipe text plus this repository's wiring (AGENT_GIT,
// REPO_NAME, RELEASE_REMOTE) is what actually runs, and either half can break it,
// so the tests run the pair and assert what it does, not how it is spelled. Each
// case copies the Makefile and make/release-alpha.mk from this checkout, so the
// suite cannot drift from the recipe. That file is vendored: do not edit it here.
//
// HERMETIC. Every case builds a throwaway repository under a temp dir, with a
// local bare repository as the release remote and a fake AGENT_GIT wrapper. The
// wrapper signs nothing, so the suite does not test signatures; it commits under
// an identity of its own, which shows that a write went through it. It is a copy
// of this test binary, which acts as the wrapper when a sentinel variable is set
// (see TestMain). The suite uses no network, no forge, no signing key and no user
// or system git configuration, and does not need the checkout to have a `dev`
// remote.
package releasealpha
