// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"bytes"
	"encoding/pem"
	"errors"
)

// ErrMalformedPEM is returned for PEM data with a block that is cut off or
// damaged.
var ErrMalformedPEM = errors.New("PEM data holds a broken block")

var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = []byte("-----END ")
)

// CheckPEM returns ErrMalformedPEM unless every PEM block in data is complete.
// pem.Decode skips a block that it cannot read, so a loop over it alone does not
// tell a short file from a damaged one. Text around the blocks is accepted, and
// so is data without a block. Text that holds the start of a BEGIN or END line
// counts as a broken block.
//
// CheckPEM does not look into the blocks. It wipes what it decodes.
func CheckPEM(data []byte) error {
	for {
		block, rest := pem.Decode(data)
		// What pem.Decode read holds the lines of the one block it returned. More
		// lines than that belong to a block it skipped.
		read, want := data, 0
		if block != nil {
			clear(block.Bytes)
			read, want = data[:len(data)-len(rest)], 1
		}
		if bytes.Count(read, pemBegin) != want || bytes.Count(read, pemEnd) != want {
			return ErrMalformedPEM
		}
		if block == nil {
			break
		}
		data = rest
	}

	// The data may end inside a BEGIN line.
	last := data[bytes.LastIndexByte(data, '\n')+1:]
	if len(last) > 0 && bytes.HasPrefix(pemBegin, last) {
		return ErrMalformedPEM
	}
	return nil
}
