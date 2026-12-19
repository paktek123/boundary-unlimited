// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/guardrails"
	"github.com/paktek123/hadd/internal/masking"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wireCanary = "CANARY-RULE-TEXT-5d1e"

func TestWireCompiler(t *testing.T) {
	mrules := []masking.Rule{
		{ID: "m-2", ScopeID: "global", Detector: masking.KindRegex, Regex: wireCanary, AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true},
		{ID: "m-1", ScopeID: "global", Detector: masking.KindRegex, Regex: "x+", AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true},
	}
	grules := []guardrails.Rule{
		{ID: "g-1", ScopeID: "global", Match: guardrails.Match{Kind: guardrails.MatchPrefix, Pattern: "DROP TABLE"}, Action: guardrails.ActionDeny, Selectors: guardrails.Selectors{AllTargets: true}, Message: "blocked", Enabled: true},
	}

	t.Run("masking source compiles to canonical bytes and the rule hash", func(t *testing.T) {
		src, err := masking.EncodeRules(mrules)
		require.NoError(t, err)
		compiled, hash, err := WireCompiler(services.SessionRuleSet_KIND_MASKING, src)
		require.NoError(t, err)
		assert.Equal(t, masking.HashRules(mrules), hash)
		// What the worker recomputes from the delivered bytes.
		back, err := masking.DecodeRules(compiled, masking.Limits{})
		require.NoError(t, err)
		assert.Equal(t, hash, masking.HashRules(back))
	})
	t.Run("guardrails source compiles to canonical bytes and the rule hash", func(t *testing.T) {
		src, err := guardrails.EncodeRules(grules)
		require.NoError(t, err)
		compiled, hash, err := WireCompiler(services.SessionRuleSet_KIND_GUARDRAILS, src)
		require.NoError(t, err)
		back, err := guardrails.DecodeRules(compiled, guardrails.Limits{})
		require.NoError(t, err)
		assert.Equal(t, hash, guardrails.HashRules(back))
		assert.Equal(t, guardrails.HashRules(grules), hash)
	})
	t.Run("works as a Holder compiler", func(t *testing.T) {
		src, err := masking.EncodeRules(mrules)
		require.NoError(t, err)
		h, err := NewHolder(WireCompiler)
		require.NoError(t, err)
		require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{services.SessionRuleSet_KIND_MASKING: src}))
		s, err := h.Get(services.SessionRuleSet_KIND_MASKING)
		require.NoError(t, err)
		assert.Equal(t, masking.HashRules(mrules), s.Hash)
	})
	t.Run("invalid sources are refused without rule text", func(t *testing.T) {
		empty, err := masking.EncodeRules(nil)
		require.NoError(t, err)
		cases := map[string]struct {
			kind services.SessionRuleSet_Kind
			src  []byte
		}{
			"nil":           {services.SessionRuleSet_KIND_MASKING, nil},
			"garbage":       {services.SessionRuleSet_KIND_MASKING, []byte("{" + wireCanary)},
			"zero rules":    {services.SessionRuleSet_KIND_MASKING, empty},
			"unknown field": {services.SessionRuleSet_KIND_GUARDRAILS, []byte(`{"version":1,"rules":[],"x":"` + wireCanary + `"}`)},
			"bad version":   {services.SessionRuleSet_KIND_GUARDRAILS, []byte(`{"version":99,"rules":[{"id":"` + wireCanary + `"}]}`)},
			"unknown kind":  {services.SessionRuleSet_KIND_UNSPECIFIED, []byte("{}")},
		}
		for name, c := range cases {
			b, h, err := WireCompiler(c.kind, c.src)
			require.ErrorIs(t, err, ErrInvalidSource, name)
			assert.Nil(t, b, name)
			assert.Empty(t, h, name)
			assert.NotContains(t, err.Error(), wireCanary, name)
		}
	})
}

// WireCompiler defers semantic validity (the regex) to the per-session
// Compile, as its doc comment states. This pins that the deferral is safe: a
// source with an invalid regex passes the wire compiler but the per-session
// compile refuses it, and the refusal never carries the rule text.
func TestWireCompiler_InvalidRegexIsRefusedAtSessionCompile(t *testing.T) {
	bad := []masking.Rule{
		{ID: "m-bad", ScopeID: "global", Detector: masking.KindRegex, Regex: "(" + wireCanary, AppliesTo: masking.Selectors{AllTargets: true}, Enabled: true},
	}
	src, err := masking.EncodeRules(bad)
	require.NoError(t, err)
	compiled, _, err := WireCompiler(services.SessionRuleSet_KIND_MASKING, src)
	require.NoError(t, err)
	rules, err := masking.DecodeRules(compiled, masking.Limits{})
	require.NoError(t, err)
	_, err = masking.Compile(rules, masking.SessionInfo{TargetID: "tssh_1234567890"}, masking.Limits{})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), wireCanary)
}
