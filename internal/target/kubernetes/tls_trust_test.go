// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"encoding/pem"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/target/kubernetes/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSTrustRoundTripAndRefusals(t *testing.T) {
	ctx := context.Background()
	ca := testCertPEM(t)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("test-only")}))

	t.Run("unset is empty with no error", func(t *testing.T) {
		tg := &Target{Target: &store.Target{}}
		c, n, err := tg.TLSTrust(ctx)
		require.NoError(t, err)
		assert.Empty(t, c)
		assert.Empty(t, n)
	})
	t.Run("round trip", func(t *testing.T) {
		tg := &Target{Target: &store.Target{}}
		require.NoError(t, tg.SetTLSTrust(ctx, ca, "kube.example.com"))
		c, n, err := tg.TLSTrust(ctx)
		require.NoError(t, err)
		assert.Equal(t, ca, c)
		assert.Equal(t, "kube.example.com", n)
		cl := tg.Clone().(*Target)
		assert.Equal(t, ca, cl.GetCaCertificate())
	})
	t.Run("private key refused and not stored", func(t *testing.T) {
		tg := &Target{Target: &store.Target{}}
		err := tg.SetTLSTrust(ctx, keyPEM, "kube.example.com")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "test-only")
		assert.Empty(t, tg.GetCaCertificate())
	})
	t.Run("bad server name refused", func(t *testing.T) {
		tg := &Target{Target: &store.Target{}}
		require.Error(t, tg.SetTLSTrust(ctx, ca, "10.0.0.5"))
		require.Error(t, tg.SetTLSTrust(ctx, ca, "has space.example.com"))
		assert.Empty(t, tg.GetTlsServerName())
	})
	t.Run("invalid stored value fails on read and on write vet", func(t *testing.T) {
		tg := &Target{Target: &store.Target{PublicId: "tkube_1234567890"}}
		tg.SetStoredTLSTrust(keyPEM, "")
		_, _, err := tg.TLSTrust(ctx)
		require.Error(t, err)
		require.Error(t, tg.VetForWrite(ctx, nil, db.UpdateOp))
	})
}
