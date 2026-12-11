// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/event/sinkqueue"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captured struct {
	path   string
	header http.Header
	body   string
}

func collector(t *testing.T, status int) (*httptest.Server, func() []captured) {
	t.Helper()
	var mu sync.Mutex
	var got []captured
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, captured{path: r.URL.Path, header: r.Header.Clone(), body: string(b)})
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []captured {
		mu.Lock()
		defer mu.Unlock()
		return append([]captured(nil), got...)
	}
}

func trustedConfig(srv *httptest.Server) Config {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return Config{
		URL:          srv.URL,
		Headers:      map[string]string{"Authorization": "Bearer fakeotlptoken123"},
		RootCAs:      pool,
		AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
}

func TestSend_PostsOTLPBatchToLogsPath(t *testing.T) {
	srv, seen := collector(t, http.StatusOK)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)

	batch := [][]byte{
		[]byte(`{"id":"1","type":"audit","time":"2026-12-07T10:00:00Z","data":{"k":"v"}}`),
		[]byte(`{"id":"2","type":"observation","time":"not a time"}`),
	}
	require.NoError(t, s.Send(context.Background(), batch))

	got := seen()
	require.Len(t, got, 1)
	assert.Equal(t, "/v1/logs", got[0].path)
	assert.Equal(t, "Bearer fakeotlptoken123", got[0].header.Get("Authorization"))
	assert.Equal(t, "application/json", got[0].header.Get("Content-Type"))
	assert.Contains(t, got[0].body, "resourceLogs")
	assert.Contains(t, got[0].body, `\"id\":\"1\"`)
	assert.Contains(t, got[0].body, "event.type")
}

func TestSend_NonSuccessIsDeliveryFailure(t *testing.T) {
	srv, _ := collector(t, http.StatusInternalServerError)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)
	err = s.Send(context.Background(), [][]byte{[]byte(`{"id":"1"}`)})
	require.ErrorIs(t, err, ErrDelivery)
	assert.NotContains(t, err.Error(), "fakeotlptoken123")
	assert.NotContains(t, err.Error(), srv.URL)
}

func TestSend_ClientErrorIsPermanentExceptRetryable(t *testing.T) {
	tests := []struct {
		status    int
		permanent bool
	}{
		{http.StatusBadRequest, true},
		{http.StatusUnauthorized, true},
		{http.StatusForbidden, true},
		{http.StatusRequestTimeout, false},
		{http.StatusTooManyRequests, false},
		{http.StatusInternalServerError, false},
	}
	for _, tc := range tests {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			srv, _ := collector(t, tc.status)
			s, err := New(trustedConfig(srv))
			require.NoError(t, err)
			err = s.Send(context.Background(), [][]byte{[]byte(`{"id":"1"}`)})
			require.ErrorIs(t, err, ErrDelivery)
			assert.Equal(t, tc.permanent, errors.Is(err, sinkqueue.ErrPermanent))
		})
	}
}

func TestSend_InvalidEntryRefusedWithoutRequest(t *testing.T) {
	srv, seen := collector(t, http.StatusOK)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)
	err = s.Send(context.Background(), [][]byte{[]byte(`not json`)})
	require.ErrorIs(t, err, ErrInvalidEntry)
	assert.Empty(t, seen())
}

func TestSend_EmptyBatchIsNoop(t *testing.T) {
	srv, seen := collector(t, http.StatusOK)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)
	require.NoError(t, s.Send(context.Background(), nil))
	assert.Empty(t, seen())
}

func TestNew_FailsClosed(t *testing.T) {
	base := func() Config {
		return Config{URL: "https://collector.example.com", Headers: map[string]string{"Authorization": "env://X"}}
	}
	tests := map[string]func(c *Config){
		"plain http":             func(c *Config) { c.URL = "http://collector.example.com" },
		"userinfo":               func(c *Config) { c.URL = "https://u:p@collector.example.com" },
		"fragment":               func(c *Config) { c.URL = "https://collector.example.com#x" },
		"bad header name":        func(c *Config) { c.Headers = map[string]string{"Bad Name": "v"} },
		"header value with CRLF": func(c *Config) { c.Headers = map[string]string{"X-A": "a\r\nX-B: b"} },
		"empty header value":     func(c *Config) { c.Headers = map[string]string{"X-A": ""} },
		"negative timeout":       func(c *Config) { c.Timeout = -1 },
		"timeout too large":      func(c *Config) { c.Timeout = MaxTimeout + 1 },
		"wildcard cidr":          func(c *Config) { c.AllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			c := base()
			mutate(&c)
			_, err := New(c)
			require.ErrorIs(t, err, ErrInvalidConfig)
		})
	}
}

func TestSenderRedacts(t *testing.T) {
	s, err := New(Config{URL: "https://collector.example.com", Headers: map[string]string{"Authorization": "Bearer fakeotlptoken123"}})
	require.NoError(t, err)
	for _, out := range []string{s.String(), s.GoString()} {
		assert.NotContains(t, out, "collector.example.com")
		assert.True(t, strings.Contains(out, "redacted"))
	}
}
