// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

// Package fipsgate holds the tests for the Makefile's test-fips target. It has
// no code of its own. The tests run the target from this checkout with a
// stand-in for the go command, so they check which passes the target makes
// without making them.
package fipsgate
