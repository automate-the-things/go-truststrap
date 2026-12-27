// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSystemdUnit_StartLimitSection checks that the shipped unit sets its start
// limits in [Unit]. systemd ignores StartLimitIntervalSec in [Service].
func TestSystemdUnit_StartLimitSection(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "init", "truststrap.service"))
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}

	sections := make(map[string][]string)
	section := ""
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if key, _, ok := strings.Cut(line, "="); ok {
			sections[key] = append(sections[key], section)
		}
	}

	for _, key := range []string{"StartLimitIntervalSec", "StartLimitBurst"} {
		got := sections[key]
		if len(got) != 1 || got[0] != "[Unit]" {
			t.Errorf("%s is set in %v, want exactly once in [Unit]", key, got)
		}
	}
}
