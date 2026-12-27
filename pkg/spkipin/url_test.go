// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckServerURL(t *testing.T) {
	for _, url := range []string{"https://kms.example.com", "HTTPS://[::1]:8443/v1", "https://192.0.2.1:8443"} {
		assert.NoError(t, CheckServerURL(url), url)
	}
	for _, url := range []string{"", "http://kms.example.com", "kms.example.com", "kms.example.com:8443", "//kms.example.com", "file:///bundle"} {
		assert.ErrorIs(t, CheckServerURL(url), ErrInsecureURL, url)
	}
	for _, url := range []string{"https://", "https:///v1", "https://:8443", "https://kms.example.com:port"} {
		assert.Error(t, CheckServerURL(url), url)
	}
}
