// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package licencestatement

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/jeremyhahn/go-truststrap/internal/labstrings"
)

// plant writes files into a temporary tree and returns its root.
func plant(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestEveryTrackedFileStatesTheProjectLicence(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the repository root is not two levels up: %v", err)
	}
	files, err := labstrings.TrackedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no tracked file was listed")
	}
	findings, err := Check(root, files)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
}

func TestAPlantedHeaderOfAnotherLicenceIsCaught(t *testing.T) {
	const tag = "SPDX-License-Identifier:"
	root := plant(t, map[string]string{
		"good.go":        "// Copyright\n// " + tag + " Apache-2.0\n\npackage good\n",
		"crlf.go":        "// " + tag + " Apache-2.0\r\npackage crlf\r\n",
		"page.html":      "<!-- " + tag + " Apache-2.0 -->\n",
		"none.txt":       "no licence is stated here\n",
		"prose.md":       "Each file carries an `" + tag + " MIT` line.\n",
		"code.go":        "var header = \"// " + tag + " MIT\"\n",
		"mit.go":         "// Copyright\n// " + tag + " MIT\n",
		"sub/Dockerfile": "FROM scratch\n# " + tag + " AGPL-3.0-or-later OR Commercial\n",
		"both.c":         "/* " + tag + " Apache-2.0 OR MIT */\n",
		"empty.yml":      "# " + tag + "\n",
		"bare":           tag + " MIT\n",
	})
	files := []string{
		"bare", "both.c", "code.go", "crlf.go", "deleted.go", "empty.yml", "good.go",
		"mit.go", "none.txt", "page.html", "prose.md", "sub", "sub/Dockerfile",
	}

	got, err := Check(root, files)
	if err != nil {
		t.Fatal(err)
	}
	want := []Finding{
		{Path: "bare", Line: 1, Licence: "MIT"},
		{Path: "both.c", Line: 1, Licence: "Apache-2.0 OR MIT"},
		{Path: "empty.yml", Line: 1, Licence: ""},
		{Path: "mit.go", Line: 2, Licence: "MIT"},
		{Path: "sub/Dockerfile", Line: 2, Licence: "AGPL-3.0-or-later OR Commercial"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Check found\n%v\nwant\n%v", got, want)
	}
	if s := got[3].String(); !strings.Contains(s, "mit.go:2") || !strings.Contains(s, "MIT") || !strings.Contains(s, Project) {
		t.Errorf("the finding %q does not name the file, the line and both licences", s)
	}
}

func TestCheckNamesAFileItCannotRead(t *testing.T) {
	root := plant(t, map[string]string{"file": "content\n"})

	// A file where a directory is expected fails for every user, root included.
	_, err := Check(root, []string{"file/below"})
	var readErr *ReadError
	if !errors.As(err, &readErr) {
		t.Fatalf("Check returned %v, want a *ReadError", err)
	}
	if !errors.Is(err, syscall.ENOTDIR) || !strings.Contains(err.Error(), "below") {
		t.Errorf("the error %q does not carry its cause and its file", err)
	}
}
