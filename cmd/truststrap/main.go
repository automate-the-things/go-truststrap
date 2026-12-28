// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import "log/slog"

func main() {
	if code := run(); code != ExitSuccess {
		exitFunc(code)
	}
}

// run is main's body with the exit code returned rather than taken, so that the
// deferred shutdown sweep actually runs: exitFunc is os.Exit, and os.Exit does
// not run deferred functions. Locked memory still held at exit is key material,
// so the sweep must not be the thing an error path skips.
func run() int {
	// Size and install the process's locked-memory budget before anything can
	// allocate against it. Installation is one-shot, so this is the first thing
	// this binary does (see lockedmemory.go).
	//
	// A failure is not fatal and is not silent. Nothing is installed, so
	// go-enclave installs its own default when a command first needs locked
	// memory. What that means depends on RLIMIT_MEMLOCK at that moment:
	//   - It can be read: the default's budget is the whole limit, or unlimited
	//     where no limit applies, without the headroom this binary leaves for
	//     locked memory taken outside the allocator. A limit of
	//     zero, or of less than a page, admits nothing, so every command that
	//     needs locked memory fails.
	//   - It cannot be read: there is no default either, and every command that
	//     needs locked memory fails.
	// If an allocator was already installed, that one stays in use.
	if err := installLockedMemoryBudget(); err != nil {
		slog.Warn("could not install a locked-memory budget; go-enclave's default applies, without headroom below RLIMIT_MEMLOCK; commands that need locked memory fail if that limit is too small or cannot be read",
			"error", err)
	}
	defer wipeLockedMemory()

	if err := rootCmd.Execute(); err != nil {
		slog.Error("command failed", "error", err)
		return ExitFetchFailed
	}

	return ExitSuccess
}
