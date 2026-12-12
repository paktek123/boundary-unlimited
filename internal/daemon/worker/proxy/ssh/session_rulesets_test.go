// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy"
	services "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/require"
)

func TestApplySessionRuleSets(t *testing.T) {
	ctx := context.Background()

	t.Run("nil sets leave the config unchanged", func(t *testing.T) {
		cfg := SessionConfig{TargetId: "tssh_1"}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, nil))
		require.Nil(t, cfg.Masking)
		require.Nil(t, cfg.Guardrails)
	})
	t.Run("delivered masking set is applied with the target id", func(t *testing.T) {
		sets, _ := maskingSets(t)
		cfg := SessionConfig{TargetId: "tssh_1"}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, sets))
		require.NotNil(t, cfg.Masking)
		require.Len(t, cfg.Masking.Rules, 1)
		require.Equal(t, "tssh_1", cfg.Masking.Session.TargetID)
		require.Nil(t, cfg.Guardrails, "a masking set does not satisfy guardrails")
	})
	t.Run("hash mismatch refuses without leaking", func(t *testing.T) {
		sets, _ := maskingSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
		cfg := SessionConfig{}
		err := applySessionRuleSets(ctx, &cfg, sets)
		require.Error(t, err)
		require.NotContains(t, err.Error(), strings.Repeat("0", 64))
		require.Nil(t, cfg.Masking)
	})
	t.Run("an existing input is not overwritten", func(t *testing.T) {
		sets, _ := maskingSets(t)
		existing := &MaskingInput{PrincipalID: "u_keep"}
		cfg := SessionConfig{Masking: existing}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, sets))
		require.Same(t, existing, cfg.Masking)
	})
	t.Run("option round trips", func(t *testing.T) {
		sets, _ := maskingSets(t)
		require.Same(t, sets, proxy.GetOpts(proxy.WithSessionRuleSets(sets)).WithSessionRuleSets)
		require.Nil(t, proxy.GetOpts().WithSessionRuleSets)
	})
	t.Run("undecodable set refuses", func(t *testing.T) {
		cfg := SessionConfig{}
		err := applySessionRuleSets(ctx, &cfg, &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("not a set"), SetHash: "x",
		}}})
		require.Error(t, err)
	})
}
