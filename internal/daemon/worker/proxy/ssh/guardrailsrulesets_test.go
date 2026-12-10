// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"strings"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/paktek123/boundary-unlimited/internal/guardrails"
	"github.com/stretchr/testify/require"
)

const grCanary = "CANARY-GUARD-3c8f"

func guardSets(t *testing.T) (*services.SessionRuleSets, []guardrails.Rule) {
	t.Helper()
	rules := []guardrails.Rule{{ID: "g1", ScopeID: "global", Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "rm -rf"}, Action: guardrails.ActionDeny, Message: "blocked", Enabled: true}}
	enc, err := guardrails.EncodeRules(rules)
	require.NoError(t, err)
	return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: enc,
		SetHash: guardrails.HashRules(rules), RuleIds: []string{"g1"},
	}}}, rules
}

func TestGuardrailsInputFromRuleSets(t *testing.T) {
	ctx := context.Background()
	base := GuardrailsInput{PrincipalID: "u_1"}

	t.Run("valid set builds rules", func(t *testing.T) {
		sets, rules := guardSets(t)
		in, err := GuardrailsInputFromRuleSets(ctx, sets, true, base)
		require.NoError(t, err)
		require.Equal(t, "u_1", in.PrincipalID)
		require.Equal(t, rules[0].ID, in.Rules[0].ID)
	})
	t.Run("not required and absent means none", func(t *testing.T) {
		in, err := GuardrailsInputFromRuleSets(ctx, nil, false, base)
		require.NoError(t, err)
		require.Nil(t, in)
	})
	t.Run("required but absent is refused", func(t *testing.T) {
		for _, s := range []*services.SessionRuleSets{nil, {}} {
			in, err := GuardrailsInputFromRuleSets(ctx, s, true, base)
			require.Error(t, err)
			require.Nil(t, in)
		}
	})
	t.Run("hash mismatch is refused", func(t *testing.T) {
		sets, _ := guardSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
		in, err := GuardrailsInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
		require.Nil(t, in)
	})
	t.Run("undecodable error carries no rule text", func(t *testing.T) {
		sets, _ := guardSets(t)
		sets.RuleSets[0].CompiledSet = []byte(`{"version":1,"rules":[{"id":"` + grCanary + `"garbage`)
		_, err := GuardrailsInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
		require.NotContains(t, err.Error(), grCanary)
		require.NotContains(t, err.Error(), sets.RuleSets[0].SetHash)
	})
	t.Run("delivered set verified even when not required", func(t *testing.T) {
		sets, _ := guardSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("1", 64)
		_, err := GuardrailsInputFromRuleSets(ctx, sets, false, base)
		require.Error(t, err)
	})
	t.Run("masking only set does not satisfy required guardrails", func(t *testing.T) {
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("x"), SetHash: strings.Repeat("2", 64),
		}}}
		_, err := GuardrailsInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
	})
	t.Run("rules in base are ignored", func(t *testing.T) {
		sets, _ := guardSets(t)
		b := base
		b.Rules = []guardrails.Rule{{ID: "injected"}}
		in, err := GuardrailsInputFromRuleSets(ctx, sets, true, b)
		require.NoError(t, err)
		require.Len(t, in.Rules, 1)
		require.Equal(t, "g1", in.Rules[0].ID)
	})
}
