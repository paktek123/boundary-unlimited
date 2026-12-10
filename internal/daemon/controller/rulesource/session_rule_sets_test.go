// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const kindGuard = services.SessionRuleSet_KIND_GUARDRAILS

func loadedHolder(t *testing.T) *Holder {
	t.Helper()
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{
		kindMask:  []byte("mask-rules"),
		kindGuard: []byte("guard-rules"),
	}))
	return h
}

func TestSessionRuleSets_RequiredKindsFilled(t *testing.T) {
	h := loadedHolder(t)
	got, err := h.SessionRuleSets([]services.SessionRuleSet_Kind{kindMask, kindGuard})
	require.NoError(t, err)
	require.Len(t, got.GetRuleSets(), 2)
	want, err := h.Get(kindMask)
	require.NoError(t, err)
	assert.Equal(t, kindMask, got.RuleSets[0].GetKind())
	assert.Equal(t, want.Compiled, got.RuleSets[0].GetCompiledSet())
	assert.Equal(t, want.Hash, got.RuleSets[0].GetSetHash())
	assert.Equal(t, kindGuard, got.RuleSets[1].GetKind())

	// The payload is a copy: changing it does not change the snapshot.
	got.RuleSets[0].CompiledSet[0] = 'X'
	again, err := h.Get(kindMask)
	require.NoError(t, err)
	assert.Equal(t, want.Compiled, again.Compiled)
}

func TestSessionRuleSets_NotRequiredIsEmpty(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	got, err := h.SessionRuleSets(nil)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Empty(t, got.GetRuleSets())
}

func TestSessionRuleSets_RequiredButEmptyHolderFailsClosed(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	got, err := h.SessionRuleSets([]services.SessionRuleSet_Kind{kindMask})
	assert.ErrorIs(t, err, ErrNoSnapshot)
	assert.Nil(t, got)
}

func TestSessionRuleSets_MissingKindReturnsNoPartialPayload(t *testing.T) {
	h, err := NewHolder(fakeCompiler)
	require.NoError(t, err)
	require.NoError(t, h.Reload(map[services.SessionRuleSet_Kind][]byte{kindMask: []byte("mask-rules")}))
	got, err := h.SessionRuleSets([]services.SessionRuleSet_Kind{kindMask, kindGuard})
	assert.ErrorIs(t, err, ErrNoSnapshot)
	assert.Nil(t, got)
}

func TestSessionRuleSets_InvalidRequirementRefused(t *testing.T) {
	h := loadedHolder(t)
	for name, req := range map[string][]services.SessionRuleSet_Kind{
		"unspecified": {services.SessionRuleSet_KIND_UNSPECIFIED},
		"unknown":     {services.SessionRuleSet_Kind(99)},
		"duplicate":   {kindMask, kindMask},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := h.SessionRuleSets(req)
			assert.ErrorIs(t, err, ErrInvalidRequirement)
			assert.Nil(t, got)
		})
	}
}

func TestSessionRuleSets_ErrorsCarryNoRuleText(t *testing.T) {
	h := loadedHolder(t)
	_, err := h.SessionRuleSets([]services.SessionRuleSet_Kind{services.SessionRuleSet_Kind(99)})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "mask-rules")
	assert.NotContains(t, err.Error(), "guard-rules")
}
