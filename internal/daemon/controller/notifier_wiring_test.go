// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"testing"

	"github.com/paktek123/hadd/internal/errors"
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
// refuses to start instead of running without the configured notifications.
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
