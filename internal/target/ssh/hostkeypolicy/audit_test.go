// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/hashicorp/boundary/internal/event"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func auditTestContext(t *testing.T) (context.Context, string) {
	t.Helper()
	c := event.TestEventerConfig(t, "TestEmitChange", event.TestWithAuditSink(t))
	lock := &sync.Mutex{}
	e, err := event.NewEventer(hclog.New(&hclog.LoggerOptions{Mutex: lock, Name: "test"}), lock, "TestEmitChange", c.EventerConfig)
	require.NoError(t, err)
	ctx, err := event.NewEventerContext(context.Background(), e)
	require.NoError(t, err)
	ctx, err = event.NewRequestInfoContext(ctx, event.TestRequestInfo(t))
	require.NoError(t, err)
	return ctx, c.AllEvents.Name()
}

func TestEmitChange(t *testing.T) {
	const canary = "ssh-ed25519 CANARYKEYMATERIAL"
	key, ca := edKey(t), edKey(t)

	t.Run("emits fingerprints only", func(t *testing.T) {
		ctx, path := auditTestContext(t)
		c, changed, err := NewChange("tssh_1234567890", nil, nil, []string{key + " comment-with-free-text"}, []string{ca})
		require.NoError(t, err)
		require.True(t, changed)
		require.NoError(t, EmitChange(ctx, c))
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		out := string(b)
		assert.Contains(t, out, "ssh-host-key-policy-change")
		// Details are subject to the audit redaction config, so under the test
		// config the values are redacted; the keys of the payload are not.
		for _, k := range []string{"target_id", "previous_host_key_fingerprints", "new_host_key_fingerprints", "previous_host_ca_fingerprints", "new_host_ca_fingerprints"} {
			assert.Contains(t, out, k)
		}
		assert.NotContains(t, out, "comment-with-free-text")
		assert.NotContains(t, out, key)
	})
	t.Run("nil change emits nothing", func(t *testing.T) {
		ctx, path := auditTestContext(t)
		c, changed, err := NewChange("tssh_1234567890", []string{key}, nil, []string{key}, nil)
		require.NoError(t, err)
		require.False(t, changed)
		require.NoError(t, EmitChange(ctx, c))
		b, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.NotContains(t, string(b), "ssh-host-key-policy-change")
	})
	t.Run("missing target id is refused", func(t *testing.T) {
		ctx, _ := auditTestContext(t)
		assert.Error(t, EmitChange(ctx, &Change{}))
	})
	t.Run("invalid entries never reach an event", func(t *testing.T) {
		_, _, err := NewChange("tssh_1234567890", nil, nil, []string{canary}, nil)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "CANARYKEYMATERIAL")
	})
}
