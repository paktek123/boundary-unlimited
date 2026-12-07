// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"net/http"
	"testing"

	"github.com/hashicorp/boundary/internal/cmd/base"
	"github.com/mitchellh/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeCommitSha = "0123456789abcdef0123456789abcdef01234567"

func runPin(t *testing.T, fn, addr string, args ...string) (int, *cli.MockUi) {
	t.Helper()
	t.Setenv("BOUNDARY_TEST_RB_TOKEN", "at_1234567890_fakefakefake")
	ui := cli.NewMockUi()
	c := &PinCommand{Command: base.NewCommand(ui), Func: fn}
	full := append([]string{"-addr", addr, "-token", "env://BOUNDARY_TEST_RB_TOKEN", "-keyring-type", "none"}, args...)
	return c.Run(full), ui
}

func TestPinCreate(t *testing.T) {
	pinArgs := []string{"-scope-id", "p_1234567890", "-name", "fake runbook", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh"}

	t.Run("sends one request and prints the pinned reference", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, ui := runPin(t, "create", srv.URL, pinArgs...)
		assert.Equal(t, base.CommandSuccess, code)
		require.Len(t, seen(), 1)
		assert.Equal(t, "POST", seen()[0].method)
		assert.Contains(t, ui.OutputWriter.String(), "rb_fake1")
		assert.NotContains(t, ui.OutputWriter.String(), "script_body")
	})

	t.Run("missing scope id is a user error and sends nothing", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, ui := runPin(t, "create", srv.URL, "-name", "x", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Contains(t, ui.ErrorWriter.String(), "Scope ID must be passed")
		assert.Empty(t, seen())
	})

	t.Run("unpinned commit is refused before sending", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, _ := runPin(t, "create", srv.URL, "-scope-id", "p_1234567890", "-commit-sha", "main", "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandCliError, code)
		assert.Empty(t, seen())
	})

	t.Run("parameters and script bodies are not accepted", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, _ := runPin(t, "create", srv.URL, append(pinArgs, "-script-body", "echo hi")...)
		assert.Equal(t, base.CommandUserError, code)
		assert.Empty(t, seen())
	})
}

func TestPinUpdate(t *testing.T) {
	t.Run("missing version is a user error and sends nothing", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Contains(t, ui.ErrorWriter.String(), "-version is required")
		assert.Empty(t, seen())
	})

	t.Run("missing id is a user error and sends nothing", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, _ := runPin(t, "update", srv.URL, "-version", "2", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Empty(t, seen())
	})

	t.Run("sends one request with the id and version", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, itemJSON)
		code, _ := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "2", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandSuccess, code)
		require.Len(t, seen(), 1)
		assert.Contains(t, seen()[0].path, "rb_fake1")
	})
}
