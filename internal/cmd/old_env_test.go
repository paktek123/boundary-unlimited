// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package cmd

import (
	"bytes"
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
