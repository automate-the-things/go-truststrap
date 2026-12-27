// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: MIT

package truststrap

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidConfig indicates the bootstrapper configuration is invalid or
	// missing required fields.
	ErrInvalidConfig = errors.New("truststrap: invalid configuration")

	// ErrFetchFailed indicates the CA bundle fetch operation failed.
	ErrFetchFailed = errors.New("truststrap: fetch failed")

	// ErrBundlerNil indicates a nil BundleProvider was provided to the embedded
	// bootstrapper constructor.
	ErrBundlerNil = errors.New("truststrap: bundler is nil")

	// ErrDANEVerificationFailed indicates DANE/TLSA verification of the
	// retrieved CA bundle failed.
	ErrDANEVerificationFailed = errors.New("truststrap: dane verification failed")

	// ErrDNSLookupFailed indicates the DNS lookup for TLSA records failed.
	ErrDNSLookupFailed = errors.New("truststrap: dane dns lookup failed")

	// ErrDirectFetchFailed indicates the direct HTTPS CA bundle fetch failed.
	ErrDirectFetchFailed = errors.New("truststrap: direct fetch failed")

	// ErrAllMethodsFailed indicates all bootstrap methods were attempted and
	// none succeeded.
	ErrAllMethodsFailed = errors.New("truststrap: all methods failed")

	// ErrNoMethodsConfigured indicates no bootstrap methods were configured
	// (all method configs were nil or no matching methods in the order).
	ErrNoMethodsConfigured = errors.New("truststrap: no methods configured")

	// ErrMethodSkipped indicates a bootstrap method was skipped because its
	// configuration was nil.
	ErrMethodSkipped = errors.New("truststrap: method skipped")
)

// UnknownFilterError is returned when a CABundleRequest filter has a value that
// names no store type or key algorithm. It wraps ErrFetchFailed.
type UnknownFilterError struct {
	// Filter is the filter that was refused: "store type" or "algorithm".
	Filter string
	// Value is the value the caller gave.
	Value string
}

// Error names the filter and quotes its value.
func (e *UnknownFilterError) Error() string {
	return fmt.Sprintf("%v: unknown %s %q", ErrFetchFailed, e.Filter, e.Value)
}

// Unwrap returns ErrFetchFailed.
func (e *UnknownFilterError) Unwrap() error {
	return ErrFetchFailed
}

// PinNotFoundError is returned by PinStore.Get when no pin exists for the
// given host and port.
type PinNotFoundError struct {
	// Host is the server hostname that was looked up.
	Host string
	// Port is the server port that was looked up.
	Port int
}

// Error returns a descriptive message identifying the missing pin.
func (e PinNotFoundError) Error() string {
	return fmt.Sprintf("truststrap: pin not found for %s:%d", e.Host, e.Port)
}

// NilPinError is returned by PinStore.Put when a nil pin is supplied.
type NilPinError struct{}

// Error returns the nil-pin error message.
func (e NilPinError) Error() string {
	return "truststrap: pin must not be nil"
}

// InvalidPinError is returned when a pin fails field validation.
type InvalidPinError struct {
	// Reason describes the specific validation failure.
	Reason string
	// Err is the error of the SPKI pin's parser, or nil.
	Err error
}

// Unwrap returns the parser's error, or nil.
func (e InvalidPinError) Unwrap() error {
	return e.Err
}

// Error returns the validation failure message.
func (e InvalidPinError) Error() string {
	return fmt.Sprintf("truststrap: invalid pin: %s", e.Reason)
}

// TOFURejectedError is returned when the ConfirmFunc rejects a newly captured
// TOFU pin. The pin is not persisted when this error occurs.
type TOFURejectedError struct {
	// Host is the server hostname whose pin was rejected.
	Host string
	// Port is the server port whose pin was rejected.
	Port int
	// Pin is the captured pin that was rejected.
	Pin *Pin
	// Err is the underlying error returned by ConfirmFunc.
	Err error
}

// Error returns a message identifying the rejection site and reason.
func (e TOFURejectedError) Error() string {
	return fmt.Sprintf("truststrap: tofu pin rejected for %s:%d: %v", e.Host, e.Port, e.Err)
}

// Unwrap returns the underlying ConfirmFunc error for use with errors.Is/As.
func (e TOFURejectedError) Unwrap() error {
	return e.Err
}

// TOFUCaptureFailedError is returned when the initial TLS dial to capture
// the server's leaf certificate fails before a pin can be computed.
type TOFUCaptureFailedError struct {
	// Err is the underlying dial or handshake error.
	Err error
}

// Error returns a message describing the capture failure.
func (e TOFUCaptureFailedError) Error() string {
	return fmt.Sprintf("truststrap: tofu pin capture failed: %v", e.Err)
}

// Unwrap returns the underlying error for use with errors.Is/As.
func (e TOFUCaptureFailedError) Unwrap() error {
	return e.Err
}

// TOFUPinStoreRequiredError is returned by NewTOFUBootstrapper when no PinStore
// is provided in the configuration.
type TOFUPinStoreRequiredError struct{}

// Error returns the missing-pin-store error message.
func (e TOFUPinStoreRequiredError) Error() string {
	return "truststrap: tofu pin store is required"
}
