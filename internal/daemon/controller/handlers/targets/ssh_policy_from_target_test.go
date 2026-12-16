// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"errors"
	"testing"

	"github.com/hashicorp/boundary/internal/credential"
	"github.com/hashicorp/boundary/internal/target"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSshPolicyFromTarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	injected := []target.CredentialSource{gateSource{p: credential.InjectedApplicationPurpose}}
	brokered := []target.CredentialSource{gateSource{p: credential.BrokeredPurpose}}
	const key = "ssh-ed25519 AAAAcanarykeybody"

	t.Run("injection with a stored policy", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &gateTarget{typ: sshSubtype, keys: []string{key}}, injected)
		require.NoError(t, err)
		assert.True(t, st.FeaturesEnabled)
		assert.False(t, st.RecordingEnabled)
		assert.Equal(t, []string{key}, st.PinnedHostKeys)
	})
	t.Run("recording flag is read from the target", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &gateTarget{typ: sshSubtype, recording: true, keys: []string{key}}, nil)
		require.NoError(t, err)
		assert.True(t, st.FeaturesEnabled)
		assert.True(t, st.RecordingEnabled)
	})
	t.Run("brokered only is features off", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &gateTarget{typ: sshSubtype}, brokered)
		require.NoError(t, err)
		assert.False(t, st.FeaturesEnabled)
	})
	t.Run("unknown purpose counts as enabled", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &gateTarget{typ: sshSubtype}, []target.CredentialSource{gateSource{p: "future"}})
		require.NoError(t, err)
		assert.True(t, st.FeaturesEnabled)
		assert.Empty(t, st.PinnedHostKeys)
	})
	t.Run("unreadable policy is empty, never an error with key text", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &gateTarget{typ: sshSubtype, keys: []string{key}, err: errors.New("bad " + key)}, injected)
		require.NoError(t, err)
		assert.True(t, st.FeaturesEnabled)
		assert.Empty(t, st.PinnedHostKeys)
		assert.Empty(t, st.HostCAs)
	})
	t.Run("target that cannot report a policy has none", func(t *testing.T) {
		st, err := SshPolicyFromTarget(ctx, &noPolicyTarget{recording: true}, nil)
		require.NoError(t, err)
		assert.True(t, st.FeaturesEnabled)
		assert.Empty(t, st.PinnedHostKeys)
	})
	t.Run("non-ssh and nil targets are refused", func(t *testing.T) {
		_, err := SshPolicyFromTarget(ctx, &gateTarget{typ: "tcp"}, nil)
		assert.Error(t, err)
		_, err = SshPolicyFromTarget(ctx, nil, nil)
		assert.Error(t, err)
	})
}
