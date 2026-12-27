// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package releasesbom

// DistError is returned when the release directory cannot be read.
type DistError struct {
	// Path is the directory.
	Path string

	// Err is the underlying I/O failure.
	Err error
}

func (e *DistError) Error() string {
	return "releasesbom: reading " + e.Path + ": " + e.Err.Error()
}

func (e *DistError) Unwrap() error { return e.Err }

// MissingSBOMError names a released artifact that has no SBOM.
type MissingSBOMError struct {
	// Artifact is what the SBOM would describe: a file name in the release
	// directory, "Go module" or "container image".
	Artifact string

	// SBOM is the file name that is absent.
	SBOM string
}

func (e *MissingSBOMError) Error() string {
	return "releasesbom: " + e.Artifact + " has no SBOM: " + e.SBOM + " is missing"
}

// InvalidSBOMError is an SBOM that is not CycloneDX JSON or does not say what
// it describes.
type InvalidSBOMError struct {
	// SBOM is the file name.
	SBOM string

	// Problem says what is wrong with it.
	Problem string

	// Err is the underlying read or decoding failure, if any.
	Err error
}

func (e *InvalidSBOMError) Error() string {
	msg := "releasesbom: " + e.SBOM + ": " + e.Problem
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *InvalidSBOMError) Unwrap() error { return e.Err }

// ComponentError is a component an SBOM lists without its version or licence.
type ComponentError struct {
	// SBOM is the file name.
	SBOM string

	// Component is the component's name, with its version when it has one.
	Component string

	// Missing is what the component does not state: "version" or "licence".
	Missing string
}

func (e *ComponentError) Error() string {
	return "releasesbom: " + e.SBOM + ": component " + e.Component + " states no " + e.Missing
}

// BuildMismatchError is an SBOM that differs from the build information in the
// binary it describes.
type BuildMismatchError struct {
	// Artifact is the binary's file name.
	Artifact string

	// Module is the module path the two disagree on. It is empty when the
	// binary's build information could not be read.
	Module string

	// Built is the version the binary was built with.
	Built string

	// Stated is the version the SBOM states, or empty when it omits the module.
	Stated string

	// Err is the failure to read the binary's build information, if any.
	Err error
}

func (e *BuildMismatchError) Error() string {
	msg := "releasesbom: " + e.Artifact + ": "
	switch {
	case e.Err != nil:
		return msg + "its build information cannot be read: " + e.Err.Error()
	case e.Stated == "":
		return msg + "its SBOM omits " + e.Module + " " + e.Built
	default:
		return msg + "its SBOM states " + e.Module + " " + e.Stated + ", and it was built with " + e.Built
	}
}

func (e *BuildMismatchError) Unwrap() error { return e.Err }
