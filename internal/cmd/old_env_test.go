// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package cmd

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWarnOldEnv(t *testing.T) {
	t.Setenv("BOUNDARY_TOKEN", "secret-token-value")
	t.Setenv("BOUNDARY_ADDR", "http://old")
	t.Setenv("BOUNDARY_UNLIMITED_ADDR", "http://new")
	var out bytes.Buffer
	warnOldEnv(&out)
	assert.Contains(t, out.String(), "BOUNDARY_TOKEN is set but no longer read. Use BOUNDARY_UNLIMITED_TOKEN.")
	assert.NotContains(t, out.String(), "secret-token-value")
	assert.NotContains(t, out.String(), "BOUNDARY_ADDR")
}

// TestOldEnvSuffixesComplete keeps oldEnvSuffixes in step with the variables
// the code reads: every BOUNDARY_UNLIMITED_<suffix> literal in the cmd and api
// sources must have its suffix in the list, so a script using the old
// BOUNDARY_<suffix> name still gets the warning.
func TestOldEnvSuffixesComplete(t *testing.T) {
	listed := map[string]bool{}
	for _, s := range oldEnvSuffixes {
		listed[s] = true
	}
	re := regexp.MustCompile(`"BOUNDARY_UNLIMITED_([A-Z0-9_]+)"`)
	found := map[string]bool{}
	for _, root := range []string{".", filepath.Join("..", "..", "api")} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range re.FindAllSubmatch(b, -1) {
				found[string(m[1])] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(found) == 0 {
		t.Fatal("no BOUNDARY_UNLIMITED_ variables found; the scan is broken")
	}
	for s := range found {
		// Test-only switches are not part of the user-facing contract.
		if strings.HasPrefix(s, "ENABLE_TEST_") || strings.HasPrefix(s, "TESTING_") {
			continue
		}
		if !listed[s] {
			t.Errorf("BOUNDARY_UNLIMITED_%s is read but missing from oldEnvSuffixes", s)
		}
	}
}
