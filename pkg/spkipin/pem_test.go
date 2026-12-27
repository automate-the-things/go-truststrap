// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"encoding/pem"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Data that ends anywhere inside a block is malformed. Data that ends between
// blocks is not.
func TestCheckPEM_FindsEveryCut(t *testing.T) {
	first := "# first\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: make([]byte, 100)}))
	data := first + first
	// Without its newline the last block is still complete.
	whole := map[int]bool{len(first) - 1: true, len(data) - 1: true, len(data): true}
	for n := range len(data) + 1 {
		err := CheckPEM([]byte(data[:n]))
		begin := strings.LastIndex(data[:min(n+len("-----BEGIN "), len(data))], "\n-----BEGIN ")
		inside := begin >= 0 && n > begin+1 && !whole[n] && !(n >= len(first) && begin < len(first))
		if inside {
			assert.ErrorIs(t, err, ErrMalformedPEM, "cut at %d", n)
		} else {
			assert.NoError(t, err, "cut at %d", n)
		}
	}
}

func TestCheckPEM_AcceptsDataWithoutABlock(t *testing.T) {
	for _, data := range []string{"", "\n", "a comment", "-----\n", "----------"} {
		assert.NoError(t, CheckPEM([]byte(data)), "%q", data)
	}
}
