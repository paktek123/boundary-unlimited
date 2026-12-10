// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"errors"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validOTLP() *event.OTLPSinkTypeConfig {
	return &event.OTLPSinkTypeConfig{
		URL:     "https://collector.example.com",
		Headers: map[string]string{"Authorization": "env://FAKE_OTLP_TOKEN"},
	}
}

func TestNewOTLP_FailsClosed(t *testing.T) {
	t.Parallel()
	okResolve := func(string) ([]byte, error) { return []byte("fakeotlptoken123"), nil }
	failResolve := func(string) ([]byte, error) { return nil, errors.New("unreadable") }

	t.Run("missing config", func(t *testing.T) {
		_, err := NewOTLP(nil, Deps{ResolveSecret: okResolve})
		assert.ErrorIs(t, err, ErrBuild)
	})
	t.Run("invalid config", func(t *testing.T) {
		c := validOTLP()
		c.URL = "http://collector.example.com"
		_, err := NewOTLP(c, Deps{ResolveSecret: okResolve})
		assert.ErrorIs(t, err, ErrBuild)
	})
	t.Run("unresolvable header secret", func(t *testing.T) {
		_, err := NewOTLP(validOTLP(), Deps{ResolveSecret: failResolve})
		require.ErrorIs(t, err, ErrBuild)
		assert.NotContains(t, err.Error(), "FAKE_OTLP_TOKEN")
	})
	t.Run("empty header secret", func(t *testing.T) {
		_, err := NewOTLP(validOTLP(), Deps{ResolveSecret: func(string) ([]byte, error) { return nil, nil }})
		assert.ErrorIs(t, err, ErrBuild)
	})
	t.Run("bad timeout is refused", func(t *testing.T) {
		c := validOTLP()
		c.Timeout = "soon"
		_, err := NewOTLP(c, Deps{ResolveSecret: okResolve})
		assert.ErrorIs(t, err, ErrBuild)
	})
}

func TestNewOTLP_BuildsSinkAndDispatches(t *testing.T) {
	t.Parallel()
	okResolve := func(string) ([]byte, error) { return []byte("fakeotlptoken123"), nil }
	s, err := NewOTLP(validOTLP(), Deps{ResolveSecret: okResolve})
	require.NoError(t, err)
	require.NotNil(t, s)
	require.NoError(t, s.Close(t.Context()))

	sc := &event.SinkConfig{Type: event.OTLPSink, OTLPConfig: validOTLP()}
	got, err := New(sc, Deps{ResolveSecret: okResolve})
	require.NoError(t, err)
	require.NotNil(t, got)
	require.NoError(t, got.Close(t.Context()))
}
