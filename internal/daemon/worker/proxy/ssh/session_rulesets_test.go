// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/paktek123/hadd/internal/daemon/worker/proxy"
	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestApplySessionRuleSets(t *testing.T) {
	ctx := context.Background()

	t.Run("nil sets leave the config unchanged", func(t *testing.T) {
		cfg := SessionConfig{TargetId: "tssh_1"}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, nil, ""))
		require.Nil(t, cfg.Masking)
		require.Nil(t, cfg.Guardrails)
	})
	t.Run("delivered masking set is applied with the target id", func(t *testing.T) {
		sets, _ := maskingSets(t)
		cfg := SessionConfig{TargetId: "tssh_1"}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, sets, ""))
		require.NotNil(t, cfg.Masking)
		require.Len(t, cfg.Masking.Rules, 1)
		require.Equal(t, "tssh_1", cfg.Masking.Session.TargetID)
		require.Nil(t, cfg.Guardrails, "a masking set does not satisfy guardrails")
	})
	t.Run("hash mismatch refuses without leaking", func(t *testing.T) {
		sets, _ := maskingSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
		cfg := SessionConfig{}
		err := applySessionRuleSets(ctx, &cfg, sets, "")
		require.Error(t, err)
		require.NotContains(t, err.Error(), strings.Repeat("0", 64))
		require.Nil(t, cfg.Masking)
	})
	t.Run("an existing input is not overwritten", func(t *testing.T) {
		sets, _ := maskingSets(t)
		existing := &MaskingInput{PrincipalID: "u_keep"}
		cfg := SessionConfig{Masking: existing}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, sets, ""))
		require.Same(t, existing, cfg.Masking)
	})
	t.Run("option round trips", func(t *testing.T) {
		sets, _ := maskingSets(t)
		require.Same(t, sets, proxy.GetOpts(proxy.WithSessionRuleSets(sets)).WithSessionRuleSets)
		require.Nil(t, proxy.GetOpts().WithSessionRuleSets)
	})
	t.Run("principal id from the controller is carried into the guardrails input", func(t *testing.T) {
		sets, _ := guardSets(t)
		cfg := SessionConfig{TargetId: "tssh_1"}
		require.NoError(t, applySessionRuleSets(ctx, &cfg, sets, "u_1234567890"))
		require.NotNil(t, cfg.Guardrails)
		require.Equal(t, "u_1234567890", cfg.Guardrails.PrincipalID)
	})
	t.Run("principal option is carried by the proxy options", func(t *testing.T) {
		require.Equal(t, "u_1", proxy.GetOpts(proxy.WithSessionPrincipalId("u_1")).WithSessionPrincipalId)
		require.Empty(t, proxy.GetOpts().WithSessionPrincipalId)
	})
	t.Run("undecodable set refuses", func(t *testing.T) {
		cfg := SessionConfig{}
		err := applySessionRuleSets(ctx, &cfg, &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("not a set"), SetHash: "x",
		}}}, "")
		require.Error(t, err)
	})
	t.Run("guardrails-only set with an empty principal id refuses when used", func(t *testing.T) {
		sets, _ := guardSets(t)
		cfg := SessionConfig{TargetId: "tssh_1"}
		err := applySessionRuleSets(ctx, &cfg, sets, "")
		if err != nil {
			require.Nil(t, cfg.Guardrails)
			return
		}
		// If the set is applied, the input must still be unusable: no principal
		// id is available yet, so the session must not be relayed.
		require.NotNil(t, cfg.Guardrails)
		require.Empty(t, cfg.Guardrails.PrincipalID)
		InstallGuardrailsEmitter(nil)
		_, gerr := guardrailOptions(ctx, cfg)
		require.Error(t, gerr)
	})
}

func TestHandler_BadDeliveredRuleSetIsRefusedBeforeDial(t *testing.T) {
	ctx := context.Background()
	pt := newPasswordTarget(t)
	withDecoder(t, grDecoder(pt.addr, newSigner(t), pt.hostKey, nil))
	pb, err := anypb.New(&emptypb.Empty{})
	require.NoError(t, err)
	sets, _ := maskingSets(t)
	sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
	c1, c2 := net.Pipe()
	defer c1.Close()
	fn, err := registered(t)(ctx, ctx, nil, c2, nil, okAuth().ConnectionId, pb, nil, proxy.WithSessionRuleSets(sets))
	require.Error(t, err)
	require.Nil(t, fn)
	require.NotContains(t, err.Error(), strings.Repeat("0", 64))
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, rerr := c1.Read(make([]byte, 1))
	require.Zero(t, n)
	require.Error(t, rerr)
	require.Zero(t, pt.authTrys.Load(), "upstream must never be dialled")
}
