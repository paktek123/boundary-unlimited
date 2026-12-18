// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/sender"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildNotifier(t *testing.T) {
	ctx := context.Background()
	const canary = "canary-secret-value-0123456789"
	okResolver := func(string) ([]byte, error) { return []byte(canary), nil }
	valid := sender.Destination{Name: "ops", Type: sender.TypeWebhook, URL: "https://hooks.example.com/x", SecretRef: "env://NOTIFY_SECRET"}

	t.Run("no destinations means no notifier", func(t *testing.T) {
		n, err := buildNotifier(ctx, nil, sender.Deps{}, 0, okResolver)
		require.NoError(t, err)
		assert.Nil(t, n)
	})
	t.Run("valid destination builds", func(t *testing.T) {
		n, err := buildNotifier(ctx, []sender.Destination{valid}, sender.Deps{}, 0, okResolver)
		require.NoError(t, err)
		assert.NotNil(t, n)
	})
	for name, tc := range map[string]struct {
		dests   []sender.Destination
		resolve sender.SecretResolver
	}{
		"http url":      {[]sender.Destination{{Name: "ops", Type: sender.TypeWebhook, URL: "http://hooks.example.com/x", SecretRef: "env://S"}}, okResolver},
		"unknown type":  {[]sender.Destination{{Name: "ops", Type: "pager", URL: valid.URL, SecretRef: "env://S"}}, okResolver},
		"inline secret": {[]sender.Destination{{Name: "ops", Type: sender.TypeWebhook, URL: valid.URL, SecretRef: canary}}, okResolver},
		"unresolvable":  {[]sender.Destination{valid}, func(string) ([]byte, error) { return nil, sender.ErrSecretUnavailable }},
		"short secret":  {[]sender.Destination{valid}, func(string) ([]byte, error) { return []byte("x"), nil }},
		"duplicate":     {[]sender.Destination{valid, valid}, okResolver},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := buildNotifier(ctx, tc.dests, sender.Deps{}, 0, tc.resolve)
			require.Error(t, err)
			assert.True(t, errors.Match(errors.T(errors.InvalidParameter), err))
			assert.Contains(t, err.Error(), errNotifierBuildMsg)
			assert.Nil(t, n)
			assert.NotContains(t, err.Error(), canary)
			assert.NotContains(t, err.Error(), "hooks.example.com")
		})
	}
}

// An email destination that cannot be built (unreadable password reference or
// invalid settings) fails the build with the fixed message, so the controller
// does not register the access-request API (fail closed) instead of running
// without the configured notifications; the controller keeps running.
func TestBuildNotifierEmailFailsClosed(t *testing.T) {
	ctx := context.Background()
	email := func() sender.Destination {
		return sender.Destination{Name: "mail", Type: sender.TypeEmail, Email: &sender.EmailConfig{
			Host: "smtp.example.com", Port: 465, TLSMode: sender.EmailTLSImplicit,
			From: "boundary@example.com", To: []string{"ops@example.com"},
			Username: "mailer", PasswordRef: "env://SMTP_PASSWORD", ControllerAddr: "https://boundary.example.com",
		}}
	}
	ok := func(string) ([]byte, error) { return []byte("canary-smtp-password"), nil }

	n, err := buildNotifier(ctx, []sender.Destination{email()}, sender.Deps{}, 0, ok)
	require.NoError(t, err)
	assert.NotNil(t, n)

	bad := email()
	bad.Email.TLSMode = ""
	for name, tc := range map[string]struct {
		d       sender.Destination
		resolve sender.SecretResolver
	}{
		"unreadable password": {email(), func(string) ([]byte, error) { return nil, sender.ErrSecretUnavailable }},
		"no tls mode":         {bad, ok},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := buildNotifier(ctx, []sender.Destination{tc.d}, sender.Deps{}, 0, tc.resolve)
			require.Error(t, err)
			assert.Contains(t, err.Error(), errNotifierBuildMsg)
			assert.Nil(t, n)
			assert.NotContains(t, err.Error(), "smtp.example.com")
			assert.NotContains(t, err.Error(), "SMTP_PASSWORD")
			assert.NotContains(t, err.Error(), "canary-smtp-password")
		})
	}
}

func TestBuildAccessRequestNotifier(t *testing.T) {
	ctx := context.Background()
	const canary = "canary-secret-value-0123456789"
	okResolver := func(string) ([]byte, error) { return []byte(canary), nil }
	valid := sender.Destination{Name: "ops", Type: sender.TypeWebhook, URL: "https://hooks.example.com/x", SecretRef: "env://NOTIFY_SECRET"}

	t.Run("no destinations is not an error", func(t *testing.T) {
		n, ok := buildAccessRequestNotifier(ctx, nil, sender.Deps{}, okResolver)
		assert.True(t, ok)
		assert.Nil(t, n)
	})
	t.Run("valid destination builds", func(t *testing.T) {
		n, ok := buildAccessRequestNotifier(ctx, []sender.Destination{valid}, sender.Deps{}, okResolver)
		assert.True(t, ok)
		assert.NotNil(t, n)
	})
	t.Run("unresolvable secret fails closed", func(t *testing.T) {
		n, ok := buildAccessRequestNotifier(ctx, []sender.Destination{valid}, sender.Deps{}, func(string) ([]byte, error) { return nil, sender.ErrSecretUnavailable })
		assert.False(t, ok)
		assert.Nil(t, n)
	})
	t.Run("invalid destination fails closed", func(t *testing.T) {
		bad := valid
		bad.URL = "http://hooks.example.com/x"
		n, ok := buildAccessRequestNotifier(ctx, []sender.Destination{bad}, sender.Deps{}, okResolver)
		assert.False(t, ok)
		assert.Nil(t, n)
	})
}

type loopbackResolver struct{}

func (loopbackResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// Repeated email delivery failures write one system event through the real
// OnEmailFailure hook of buildNotifier. The destination, recipient, username,
// password reference, password and controller address all hold canary text; the
// written event must hold only the destination index, recipient count and
// failure count.
func TestBuildNotifierEmailFailureEventCanary(t *testing.T) {
	c := event.TestEventerConfig(t, t.Name())
	lock := &sync.Mutex{}
	logger := testLogger(t, lock)
	e, err := event.NewEventer(logger, lock, t.Name(), c.EventerConfig)
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	require.NoError(t, event.InitSysEventer(logger, lock, t.Name(), event.WithEventerConfig(&c.EventerConfig)))
	t.Cleanup(func() { event.TestResetSystEventer(t) })

	d := sender.Destination{Name: "leakmark-dest", Type: sender.TypeEmail, Email: &sender.EmailConfig{
		Host: "leakmark-smtp-host.example.com", Port: 465, TLSMode: sender.EmailTLSImplicit,
		From: "leakmark-from@example.com", To: []string{"leakmark-rcpt-a@example.com", "leakmark-rcpt-b@example.com"},
		Username: "leakmark-user", PasswordRef: "env://LEAKMARK_PASSWORD_REF", ControllerAddr: "https://leakmark-controller.example.com",
	}}
	n, err := buildNotifier(ctx, []sender.Destination{d}, sender.Deps{Resolver: loopbackResolver{}}, 0,
		func(string) ([]byte, error) { return []byte("leakmark-smtp-password"), nil })
	require.NoError(t, err)
	require.NotNil(t, n)

	// The guarded dialer refuses the loopback address, so every send fails.
	for i := 0; i < sender.EmailFailureThreshold; i++ {
		err := n.Notify(ctx, notify.Event{Type: "access_request.approved", RequestID: "ar_1234567890", ScopeID: "p_1234567890", Summary: "LEAKMARK-summary", Timestamp: time.Now()})
		require.Error(t, err)
	}

	b, err := os.ReadFile(c.AllEvents.Name())
	require.NoError(t, err)
	out := string(b)
	require.Contains(t, out, "email notification delivery is failing", "the failure event must be written")
	assert.Contains(t, out, "destination_index")
	assert.Contains(t, out, "recipients")
	assert.Contains(t, out, "consecutive_failures")
	for _, canary := range []string{"leakmark"} {
		assert.NotContains(t, strings.ToLower(out), canary, "no destination, address, host or credential text may reach the event")
	}
}
