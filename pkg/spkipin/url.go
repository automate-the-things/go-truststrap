// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"errors"
	"net/url"
)

// CheckServerURL returns ErrInsecureURL if rawURL is not an https URL, and
// another error if it does not parse or names no host. The client of
// NewHTTPSClient refuses an http URL too. A caller that sends something before
// its request, such as a DNS query, calls CheckServerURL first.
func CheckServerURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return ErrInsecureURL
	}
	if u.Hostname() == "" {
		return errors.New("the server URL names no host")
	}
	return nil
}
