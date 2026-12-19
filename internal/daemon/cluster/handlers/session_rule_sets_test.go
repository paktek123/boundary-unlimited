// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"errors"
	"testing"

	services "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRuleSetsSource struct {
	calls int
	out   *services.SessionRuleSets
	err   error
}

func (f *fakeRuleSetsSource) SessionRuleSets([]services.SessionRuleSet_Kind) (*services.SessionRuleSets, error) {
	f.calls++
	return f.out, f.err
}

func TestSessionRuleSetsForWorker(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	masking := []services.SessionRuleSet_Kind{services.SessionRuleSet_KIND_MASKING}
	good := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{
		{Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("c"), SetHash: "h"},
	}}
	const canary = "CANARY-compiled-rules"

	t.Run("nothing required leaves the response unchanged", func(t *testing.T) {
		t.Parallel()
		src := &fakeRuleSetsSource{out: good}
		got, err := sessionRuleSetsForWorker(ctx, src, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Zero(t, src.calls, "source must not be consulted")
		got, err = sessionRuleSetsForWorker(ctx, nil, nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("required without a source fails closed", func(t *testing.T) {
		t.Parallel()
		got, err := sessionRuleSetsForWorker(ctx, nil, masking)
		require.Error(t, err)
		assert.Nil(t, got)
	})
	t.Run("source error fails closed with fixed text", func(t *testing.T) {
		t.Parallel()
		src := &fakeRuleSetsSource{err: errors.New(canary)}
		got, err := sessionRuleSetsForWorker(ctx, src, masking)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.NotContains(t, err.Error(), canary)
	})
	t.Run("nil or short payload fails closed", func(t *testing.T) {
		t.Parallel()
		for _, out := range []*services.SessionRuleSets{nil, {}} {
			got, err := sessionRuleSetsForWorker(ctx, &fakeRuleSetsSource{out: out}, masking)
			require.Error(t, err)
			assert.Nil(t, got)
		}
	})
	t.Run("required and built returns the payload", func(t *testing.T) {
		t.Parallel()
		got, err := sessionRuleSetsForWorker(ctx, &fakeRuleSetsSource{out: good}, masking)
		require.NoError(t, err)
		require.Len(t, got.GetRuleSets(), 1)
		assert.Equal(t, "h", got.GetRuleSets()[0].GetSetHash())
	})
}

// TestDefaultRuleSetWiringIsInert pins the enforcement-first state: with no
// holder and no requirement source, LookupSession adds nothing.
func TestDefaultRuleSetWiringIsInert(t *testing.T) {
	t.Parallel()
	assert.Nil(t, sessionRuleSetsSourceFn())
	req, err := sessionRuleSetsRequirementFn(context.Background(), "tssh_1234567890")
	require.NoError(t, err)
	assert.Empty(t, req)
}
