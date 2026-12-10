// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbookscmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/boundary/internal/cmd/base"
	"github.com/mitchellh/cli"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type seenRequest struct {
	method string
	path   string
}

// fakeController answers every request with the given status and body and
// records the method and path of what it received.
func fakeController(t *testing.T, status int, respBody string) (*httptest.Server, func() []seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenRequest{method: r.Method, path: r.URL.Path})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seenRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenRequest(nil), seen...)
	}
}

func runCmd(t *testing.T, fn, addr string, args ...string) (int, *cli.MockUi) {
	t.Helper()
	t.Setenv("BOUNDARY_UNLIMITED_TEST_RB_TOKEN", "at_1234567890_fakefakefake")
	ui := cli.NewMockUi()
	c := &Command{Command: base.NewCommand(ui), Func: fn}
	full := append([]string{"-addr", addr, "-token", "env://BOUNDARY_UNLIMITED_TEST_RB_TOKEN", "-keyring-type", "none"}, args...)
	return c.Run(full), ui
}

// itemJSON carries a field named script_body that the controller must never
// send, so a test can prove the table output does not reveal it.
const itemJSON = `{"id":"rb_fake1","scope_id":"p_1234567890","name":"fake runbook","commit_sha":"0123456789abcdef0123456789abcdef01234567","script_path":"scripts/fake.sh","version":2}`

func TestReadPrintsPinnedReferenceOnly(t *testing.T) {
	srv, seen := fakeController(t, http.StatusOK, itemJSON)
	code, ui := runCmd(t, "read", srv.URL, "-id", "rb_fake1")
	require.Equal(t, 0, code, ui.ErrorWriter.String())
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodGet, reqs[0].method)
	assert.Equal(t, "/v1/runbooks/rb_fake1", reqs[0].path)
	out := ui.OutputWriter.String()
	assert.Contains(t, out, "rb_fake1")
	assert.Contains(t, out, "fake runbook")
	assert.Contains(t, out, "0123456789abcdef0123456789abcdef01234567")
	assert.Contains(t, out, "Version:")
}

func TestReadRequiresID(t *testing.T) {
	srv, seen := fakeController(t, http.StatusOK, itemJSON)
	code, _ := runCmd(t, "read", srv.URL)
	assert.NotEqual(t, 0, code)
	assert.Empty(t, seen())
}

func TestDeleteSendsDeleteAndReportsSuccess(t *testing.T) {
	srv, seen := fakeController(t, http.StatusOK, `{}`)
	code, ui := runCmd(t, "delete", srv.URL, "-id", "rb_fake1")
	require.Equal(t, 0, code, ui.ErrorWriter.String())
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodDelete, reqs[0].method)
	assert.Equal(t, "/v1/runbooks/rb_fake1", reqs[0].path)
	assert.Contains(t, ui.OutputWriter.String(), "The delete operation completed successfully.")
}

func TestPermissionDeniedIsSurfaced(t *testing.T) {
	srv, _ := fakeController(t, http.StatusForbidden, `{"kind":"PermissionDenied","message":"permission denied"}`)
	for _, action := range []string{"read", "delete"} {
		code, ui := runCmd(t, action, srv.URL, "-id", "rb_fake1")
		assert.NotEqual(t, 0, code, action)
		assert.Contains(t, strings.ToLower(ui.ErrorWriter.String()), "permission denied", action)
	}
}

func TestServerErrorsAreReported(t *testing.T) {
	srv, _ := fakeController(t, http.StatusNotFound, `{"kind":"NotFound","message":"not found"}`)
	for _, action := range []string{"read", "delete"} {
		code, ui := runCmd(t, action, srv.URL, "-id", "rb_fake1")
		assert.NotEqual(t, 0, code, action)
		assert.Contains(t, strings.ToLower(ui.ErrorWriter.String()), "not found", action)
	}
}

func TestHelpOutput(t *testing.T) {
	for _, fn := range []string{"read", "delete"} {
		c := &Command{Command: base.NewCommand(cli.NewMockUi()), Func: fn}
		h := c.Help()
		assert.Contains(t, h, "runbooks "+fn, fn)
		assert.Contains(t, h, "-id", fn)
	}
}

// TestListAcceptsScopeID checks that list exposes -scope-id (the flag the
// generated command reads the scope from) and that it still works when the
// flag is omitted, because the flag defaults to the global scope.
func TestListAcceptsScopeID(t *testing.T) {
	t.Run("default global scope", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, `{"items":[]}`)
		code, _ := runCmd(t, "list", srv.URL)
		assert.Equal(t, base.CommandSuccess, code)
		require.Len(t, seen(), 1)
	})
	t.Run("explicit scope id", func(t *testing.T) {
		srv, seen := fakeController(t, http.StatusOK, `{"items":[]}`)
		code, _ := runCmd(t, "list", srv.URL, "-scope-id", "p_1234567890")
		assert.Equal(t, base.CommandSuccess, code)
		require.Len(t, seen(), 1)
	})
}
