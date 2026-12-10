// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/hashicorp/boundary/internal/cmd/base"
	"github.com/mitchellh/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeCommitSha = "0123456789abcdef0123456789abcdef01234567"

func runPin(t *testing.T, fn, addr string, args ...string) (int, *cli.MockUi) {
	t.Helper()
	t.Setenv("BOUNDARY_UNLIMITED_TEST_RB_TOKEN", "at_1234567890_fakefakefake")
	ui := cli.NewMockUi()
	c := &PinCommand{Command: base.NewCommand(ui), Func: fn}
	full := append([]string{"-addr", addr, "-token", "env://BOUNDARY_UNLIMITED_TEST_RB_TOKEN", "-keyring-type", "none"}, args...)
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

type rbRequest struct {
	method string
	path   string
	body   string
}

// fakeRunbookServer answers GET with current and PATCH with patchStatus and
// patchBody, recording every request it sees, including the body.
func fakeRunbookServer(t *testing.T, current string, patchStatus int, patchBody string) (*httptest.Server, func() []rbRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []rbRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, rbRequest{method: r.Method, path: r.URL.Path, body: string(raw)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(current))
			return
		}
		w.WriteHeader(patchStatus)
		_, _ = w.Write([]byte(patchBody))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []rbRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]rbRequest(nil), seen...)
	}
}

const currentRunbookJSON = `{"id":"rb_fake1","scope_id":"p_1234567890","name":"fake runbook","description":"fake description","interpreter":"bash","commit_sha":"fedcba9876543210fedcba9876543210fedcba98","script_path":"scripts/old.sh","version":2}`

func patchFields(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &m))
	return m
}

func TestPinUpdate(t *testing.T) {
	t.Run("missing version is a user error and sends nothing", func(t *testing.T) {
		srv, seen := fakeRunbookServer(t, currentRunbookJSON, http.StatusOK, itemJSON)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Contains(t, ui.ErrorWriter.String(), "-version is required")
		assert.Empty(t, seen())
	})

	t.Run("missing id is a user error and sends nothing", func(t *testing.T) {
		srv, seen := fakeRunbookServer(t, currentRunbookJSON, http.StatusOK, itemJSON)
		code, _ := runPin(t, "update", srv.URL, "-version", "2", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Empty(t, seen())
	})

	t.Run("version above uint32 is refused and sends nothing", func(t *testing.T) {
		srv, seen := fakeRunbookServer(t, currentRunbookJSON, http.StatusOK, itemJSON)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "4294967297", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Contains(t, ui.ErrorWriter.String(), "out of range")
		assert.Empty(t, seen())
	})

	t.Run("partial update keeps the fields the user did not pass", func(t *testing.T) {
		srv, seen := fakeRunbookServer(t, currentRunbookJSON, http.StatusOK, itemJSON)
		code, _ := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "2", "-script-path", "scripts/new.sh")
		assert.Equal(t, base.CommandSuccess, code)
		got := seen()
		require.Len(t, got, 2)
		assert.Equal(t, http.MethodGet, got[0].method)
		assert.Equal(t, http.MethodPatch, got[1].method)
		assert.Contains(t, got[1].path, "rb_fake1")
		body := patchFields(t, got[1].body)
		assert.Equal(t, "fake runbook", body["name"])
		assert.Equal(t, "fake description", body["description"])
		assert.Equal(t, "bash", body["interpreter"])
		assert.Equal(t, "fedcba9876543210fedcba9876543210fedcba98", body["commit_sha"])
		assert.Equal(t, "scripts/new.sh", body["script_path"])
		assert.Equal(t, float64(2), body["version"])
	})

	t.Run("update of a runbook with parameters is refused with nothing patched", func(t *testing.T) {
		withParams := `{"id":"rb_fake1","scope_id":"p_1234567890","name":"fake runbook","commit_sha":"fedcba9876543210fedcba9876543210fedcba98","script_path":"scripts/old.sh","version":2,"parameters":[{"name":"p"}]}`
		srv, seen := fakeRunbookServer(t, withParams, http.StatusOK, itemJSON)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "2", "-script-path", "scripts/new.sh")
		assert.Equal(t, base.CommandUserError, code)
		assert.Contains(t, ui.ErrorWriter.String(), "cannot preserve")
		for _, r := range seen() {
			assert.NotEqual(t, http.MethodPatch, r.method)
		}
	})

	t.Run("error output never carries the token or the request body", func(t *testing.T) {
		srv, _ := fakeRunbookServer(t, currentRunbookJSON, http.StatusBadRequest, `{"status":400,"message":"fake rejection"}`)
		code, ui := runPin(t, "update", srv.URL, "-id", "rb_fake1", "-version", "2", "-description", "CANARYBODY", "-commit-sha", fakeCommitSha, "-script-path", "scripts/fake.sh")
		assert.NotEqual(t, base.CommandSuccess, code)
		out := ui.ErrorWriter.String() + ui.OutputWriter.String()
		assert.NotContains(t, out, "at_1234567890_fakefakefake")
		assert.NotContains(t, out, "CANARYBODY")
	})
}
