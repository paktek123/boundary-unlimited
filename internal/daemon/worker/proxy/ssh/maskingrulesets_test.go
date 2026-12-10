// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"strings"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/paktek123/boundary-unlimited/internal/masking"
	"github.com/stretchr/testify/require"
)

const rsCanary = "CANARY-RULESET-5d1e"

func maskingSets(t *testing.T) (*services.SessionRuleSets, []masking.Rule) {
	t.Helper()
	rules := []masking.Rule{{ID: "r1", ScopeID: "global", Detector: masking.KindAWSAccessKey, Enabled: true}}
	enc, err := masking.EncodeRules(rules)
	require.NoError(t, err)
	return &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
		Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: enc,
		SetHash: masking.HashRules(rules), RuleIds: []string{"r1"},
	}}}, rules
}

func TestMaskingInputFromRuleSets(t *testing.T) {
	ctx := context.Background()
	base := MaskingInput{PrincipalID: "u_1"}

	t.Run("valid set builds rules", func(t *testing.T) {
		sets, rules := maskingSets(t)
		in, err := MaskingInputFromRuleSets(ctx, sets, true, base)
		require.NoError(t, err)
		require.Equal(t, "u_1", in.PrincipalID)
		require.Len(t, in.Rules, 1)
		require.Equal(t, rules[0].ID, in.Rules[0].Rule.ID)
		require.Equal(t, masking.OriginParent, in.Rules[0].Origin)
	})
	t.Run("not required and absent means no masking", func(t *testing.T) {
		in, err := MaskingInputFromRuleSets(ctx, nil, false, base)
		require.NoError(t, err)
		require.Nil(t, in)
		in, err = MaskingInputFromRuleSets(ctx, &services.SessionRuleSets{}, false, base)
		require.NoError(t, err)
		require.Nil(t, in)
	})
	t.Run("required but absent is refused", func(t *testing.T) {
		for _, s := range []*services.SessionRuleSets{nil, {}} {
			in, err := MaskingInputFromRuleSets(ctx, s, true, base)
			require.Error(t, err)
			require.Nil(t, in)
		}
	})
	t.Run("hash mismatch is refused", func(t *testing.T) {
		sets, _ := maskingSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("0", 64)
		in, err := MaskingInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
		require.Nil(t, in)
	})
	t.Run("undecodable and canary stay out of the error", func(t *testing.T) {
		sets, _ := maskingSets(t)
		sets.RuleSets[0].CompiledSet = []byte(`{"version":1,"rules":[{"id":"` + rsCanary + `"` + "garbage")
		_, err := MaskingInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
		require.NotContains(t, err.Error(), rsCanary)
		require.NotContains(t, err.Error(), sets.RuleSets[0].SetHash)
	})
	t.Run("delivered set is verified even when not required", func(t *testing.T) {
		sets, _ := maskingSets(t)
		sets.RuleSets[0].SetHash = strings.Repeat("1", 64)
		_, err := MaskingInputFromRuleSets(ctx, sets, false, base)
		require.Error(t, err)
	})
	t.Run("guardrails only when masking required is refused", func(t *testing.T) {
		sets := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{
			Kind: services.SessionRuleSet_KIND_GUARDRAILS, CompiledSet: []byte("x"), SetHash: strings.Repeat("2", 64),
		}}}
		_, err := MaskingInputFromRuleSets(ctx, sets, true, base)
		require.Error(t, err)
	})
	t.Run("rules in base are ignored", func(t *testing.T) {
		sets, _ := maskingSets(t)
		b := base
		b.Rules = []masking.PolicyRule{{Rule: masking.Rule{ID: "injected"}}}
		in, err := MaskingInputFromRuleSets(ctx, sets, true, b)
		require.NoError(t, err)
		require.Len(t, in.Rules, 1)
		require.Equal(t, "r1", in.Rules[0].Rule.ID)
	})
}
