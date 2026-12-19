// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A session's rules are a snapshot taken when the input is built: a rule set
// delivered or mutated afterwards (for another session, or by a later
// controller reload) must not change an input that is already built. This is
// the "running session unaffected by a later set" acceptance criterion of #408
// and #409.
func TestMaskingInputFromRuleSets_IsASnapshot(t *testing.T) {
	ctx := context.Background()
	sets, rules := maskingSets(t)
	in, err := MaskingInputFromRuleSets(ctx, sets, true, MaskingInput{PrincipalID: "u_1"})
	require.NoError(t, err)
	require.Len(t, in.Rules, 1)
	want := in.Rules[0].Rule.ID
	require.Equal(t, rules[0].ID, want)

	// A later delivery replaces the compiled bytes and the hash in place.
	other := []masking.Rule{
		{ID: "r1", ScopeID: "global", Detector: masking.KindAWSAccessKey, Enabled: true},
		{ID: "r2", ScopeID: "global", Detector: masking.KindAWSAccessKey, Enabled: true},
	}
	enc, err := masking.EncodeRules(other)
	require.NoError(t, err)
	sets.RuleSets[0].CompiledSet = enc
	sets.RuleSets[0].SetHash = masking.HashRules(other)
	sets.RuleSets[0].RuleIds = []string{"r1", "r2"}

	assert.Len(t, in.Rules, 1, "the built input keeps the rules of its own delivery")
	assert.Equal(t, want, in.Rules[0].Rule.ID)
}

func TestGuardrailsInputFromRuleSets_IsASnapshot(t *testing.T) {
	ctx := context.Background()
	sets, _ := guardSets(t)
	in, err := GuardrailsInputFromRuleSets(ctx, sets, true, GuardrailsInput{PrincipalID: "u_1"})
	require.NoError(t, err)
	n := len(in.Rules)
	require.NotZero(t, n)
	want := guardrails.HashRules(in.Rules)

	for _, rs := range sets.RuleSets {
		if rs.Kind == services.SessionRuleSet_KIND_GUARDRAILS {
			rs.CompiledSet = []byte("replaced by a later delivery")
			rs.SetHash = "0"
		}
	}

	assert.Len(t, in.Rules, n)
	assert.Equal(t, want, guardrails.HashRules(in.Rules))
}
