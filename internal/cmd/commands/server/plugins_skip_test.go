// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package server

import (
	"os"
	"testing"
)

// skipWithoutEmbeddedPlugins skips a test that starts a full controller. The
// controller registers the embedded host plugins at startup, and those exist
// only after `make build-plugins`. Without them it exits with a plugin error,
// which says nothing about the code under test.
func skipWithoutEmbeddedPlugins(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("../../../../plugins/boundary/assets/boundary-plugin-aws.gz"); err != nil {
		t.Skip("embedded host plugins are not built; run `make build-plugins` to run this test")
	}
}
