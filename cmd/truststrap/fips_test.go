// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build fips

package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A FIPS build leaves no command out, and serve makes its key and serves.
func TestFIPS_ServeRuns(t *testing.T) {
	serveFixture(t)
	url, stop := startServe(t)
	bundle, err := fetchSPKI(t.Context(), url, filePin(t, serveCertFile), "", "")
	require.NoError(t, err)
	assert.NotEmpty(t, bundle)
	require.NoError(t, stop())
}
