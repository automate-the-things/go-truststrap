// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package spkipin

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxErrorMessageSize bounds how much of a server's error message is kept.
const maxErrorMessageSize = 1 << 10

// ServerError is returned when the server answers a bundle request with a
// status other than 200.
type ServerError struct {
	// StatusCode is the HTTP status code.
	StatusCode int

	// Message is the start of the response body, the server's own words.
	Message string
}

// Error names the status and quotes the server's message.
func (e *ServerError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("spkipin: server returned %d", e.StatusCode)
	}
	return fmt.Sprintf("spkipin: server returned %d: %q", e.StatusCode, e.Message)
}

// ReadBundleResponse reads the CA bundle from a bootstrap server's HTTP
// response. It does not close the body. It returns a *ServerError for a status
// other than 200, ErrResponseTooLarge for a body over MaxResponseSize, which is
// never cut short, and ErrEmptyResponse for an empty one.
func ReadBundleResponse(resp *http.Response) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		// The status is the error; a message that cannot be read adds nothing.
		message, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorMessageSize))
		return nil, &ServerError{
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(message)),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if len(body) > MaxResponseSize {
		return nil, ErrResponseTooLarge
	}
	if len(body) == 0 {
		return nil, ErrEmptyResponse
	}
	return body, nil
}
