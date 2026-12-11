// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/paktek123/boundary-unlimited/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fakeSHA = "0123456789abcdef0123456789abcdef01234567"

type recorded struct {
	method string
	path   string
	query  string
	body   map[string]any
}

func newTestClient(t *testing.T, status int, respBody string) (*Client, func() []recorded) {
	t.Helper()
	var mu sync.Mutex
	var seen []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery}
		if r.Body != nil && r.ContentLength != 0 {
			m := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&m)
			rec.body = m
		}
		mu.Lock()
		seen = append(seen, rec)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	cfg, err := api.DefaultConfig()
	require.NoError(t, err)
	cfg.Addr = srv.URL
	ac, err := api.NewClient(cfg)
	require.NoError(t, err)
	return NewClient(ac), func() []recorded {
		mu.Lock()
		defer mu.Unlock()
		return append([]recorded(nil), seen...)
	}
}

func TestCreateSendsPinOnly(t *testing.T) {
	c, seen := newTestClient(t, http.StatusOK, `{"id":"rb_1234567890","scope_id":"p_1234567890","commit_sha":"`+fakeSHA+`","script_path":"a.sh","version":1}`)
	res, err := c.Create(context.Background(), &Runbook{
		ScopeId:      "p_1234567890",
		Name:         "fake",
		CommitSha:    fakeSHA,
		ScriptPath:   "a.sh",
		Id:           "rb_should_not_be_sent",
		ScriptSha256: "should-not-be-sent",
	})
	require.NoError(t, err)
	assert.Equal(t, "rb_1234567890", res.GetItem().Id)
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodPost, reqs[0].method)
	assert.Equal(t, "/v1/runbooks", reqs[0].path)
	assert.Equal(t, fakeSHA, reqs[0].body["commit_sha"])
	assert.NotContains(t, reqs[0].body, "id")
	assert.NotContains(t, reqs[0].body, "script_sha256")
}

func TestCreateRefusesUnpinned(t *testing.T) {
	cases := map[string]*Runbook{
		"nil":       nil,
		"no scope":  {CommitSha: fakeSHA, ScriptPath: "a.sh"},
		"no sha":    {ScopeId: "p_1234567890", ScriptPath: "a.sh"},
		"short sha": {ScopeId: "p_1234567890", CommitSha: "abc123", ScriptPath: "a.sh"},
		"upper hex": {ScopeId: "p_1234567890", CommitSha: "0123456789ABCDEF0123456789ABCDEF01234567", ScriptPath: "a.sh"},
		"no path":   {ScopeId: "p_1234567890", CommitSha: fakeSHA},
	}
	for name, item := range cases {
		t.Run(name, func(t *testing.T) {
			c, seen := newTestClient(t, http.StatusOK, `{}`)
			_, err := c.Create(context.Background(), item)
			require.Error(t, err)
			assert.Empty(t, seen())
		})
	}
}

func TestUpdateSendsPatchWithVersion(t *testing.T) {
	c, seen := newTestClient(t, http.StatusOK, `{"id":"rb_1234567890","commit_sha":"`+fakeSHA+`","script_path":"b.sh","version":3}`)
	res, err := c.Update(context.Background(), "rb_1234567890", &Runbook{CommitSha: fakeSHA, ScriptPath: "b.sh", Version: 2})
	require.NoError(t, err)
	assert.Equal(t, "b.sh", res.GetItem().ScriptPath)
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodPatch, reqs[0].method)
	assert.Equal(t, "/v1/runbooks/rb_1234567890", reqs[0].path)
	assert.EqualValues(t, 2, reqs[0].body["version"])
}

func TestUpdateRefusesMissingVersionOrPin(t *testing.T) {
	c, seen := newTestClient(t, http.StatusOK, `{}`)
	_, err := c.Update(context.Background(), "rb_1234567890", &Runbook{CommitSha: fakeSHA, ScriptPath: "b.sh"})
	require.Error(t, err)
	_, err = c.Update(context.Background(), "rb_1234567890", &Runbook{CommitSha: "", ScriptPath: "b.sh", Version: 1})
	require.Error(t, err)
	_, err = c.Update(context.Background(), "", &Runbook{CommitSha: fakeSHA, ScriptPath: "b.sh", Version: 1})
	require.Error(t, err)
	assert.Empty(t, seen())
}

func TestListSendsScopeAndPaging(t *testing.T) {
	c, seen := newTestClient(t, http.StatusOK, `{"items":[{"id":"rb_1234567890","commit_sha":"`+fakeSHA+`"}],"response_type":"complete","list_token":""}`)
	res, err := c.List(context.Background(), "p_1234567890", WithPageSize(10), WithListToken("tok"))
	require.NoError(t, err)
	require.Len(t, res.Items, 1)
	assert.Equal(t, "complete", res.ResponseType)
	reqs := seen()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodGet, reqs[0].method)
	assert.Equal(t, "/v1/runbooks", reqs[0].path)
	assert.Contains(t, reqs[0].query, "scope_id=p_1234567890")
	assert.Contains(t, reqs[0].query, "page_size=10")
	assert.Contains(t, reqs[0].query, "list_token=tok")

	_, err = c.List(context.Background(), "")
	require.Error(t, err)
}

func TestServerErrorsPassThroughForWrites(t *testing.T) {
	c, _ := newTestClient(t, http.StatusForbidden, `{"kind":"PermissionDenied","message":"permission denied"}`)
	_, err := c.Create(context.Background(), &Runbook{ScopeId: "p_1234567890", CommitSha: fakeSHA, ScriptPath: "a.sh"})
	require.Error(t, err)
	assert.NotNil(t, api.AsServerError(err))
	_, err = c.Update(context.Background(), "rb_1234567890", &Runbook{CommitSha: fakeSHA, ScriptPath: "a.sh", Version: 1})
	require.Error(t, err)
	assert.NotNil(t, api.AsServerError(err))
}
