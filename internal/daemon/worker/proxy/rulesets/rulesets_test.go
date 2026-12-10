// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package rulesets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// canary is test data: it must never appear in an error message.
const canary = "canary-pattern-test-only"

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// recomputeSHA is a stand-in verifier: it hashes the bytes directly.
func recomputeSHA(_ services.SessionRuleSet_Kind, compiled []byte) (string, error) {
	return hashOf(compiled), nil
}

func validSet(kind services.SessionRuleSet_Kind, body string) *services.SessionRuleSet {
	b := []byte(body)
	return &services.SessionRuleSet{Kind: kind, CompiledSet: b, SetHash: hashOf(b), RuleIds: []string{"r_1"}}
}

func TestVerify(t *testing.T) {
	ctx := context.Background()
	masking := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_MASKING: true}
	both := map[services.SessionRuleSet_Kind]bool{services.SessionRuleSet_KIND_MASKING: true, services.SessionRuleSet_KIND_GUARDRAILS: true}
	big := strings.Repeat("a", MaxSetBytes+1)
	tests := []struct {
		name     string
		in       *services.SessionRuleSets
		required map[services.SessionRuleSet_Kind]bool
		recomp   Recompute
		wantN    int
		wantErr  bool
	}{
		{"valid masking set", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m")}}, masking, recomputeSHA, 1, false},
		{"valid both kinds", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m"), validSet(services.SessionRuleSet_KIND_GUARDRAILS, "g")}}, both, recomputeSHA, 2, false},
		{"nothing required and nothing sent", &services.SessionRuleSets{}, nil, recomputeSHA, 0, false},
		{"nil input refused", nil, masking, recomputeSHA, 0, true},
		{"required kind missing", &services.SessionRuleSets{}, masking, recomputeSHA, 0, true},
		{"no verifier installed", &services.SessionRuleSets{}, nil, nil, 0, true},
		{"unknown kind", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_UNSPECIFIED, "m")}}, nil, recomputeSHA, 0, true},
		{"duplicate kind", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m"), validSet(services.SessionRuleSet_KIND_MASKING, "n")}}, nil, recomputeSHA, 0, true},
		{"too many sets", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m"), validSet(services.SessionRuleSet_KIND_GUARDRAILS, "g"), validSet(services.SessionRuleSet_KIND_GUARDRAILS, "h")}}, nil, recomputeSHA, 0, true},
		{"empty set", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{{Kind: services.SessionRuleSet_KIND_MASKING, SetHash: hashOf(nil)}}}, nil, recomputeSHA, 0, true},
		{"oversized set", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, big)}}, nil, recomputeSHA, 0, true},
		{"too many rule ids", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{func() *services.SessionRuleSet {
			s := validSet(services.SessionRuleSet_KIND_MASKING, "m")
			s.RuleIds = make([]string, MaxRuleIDs+1)
			return s
		}()}}, nil, recomputeSHA, 0, true},
		{"oversized rule id", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{func() *services.SessionRuleSet {
			s := validSet(services.SessionRuleSet_KIND_MASKING, "m")
			s.RuleIds = []string{strings.Repeat("r", MaxRuleIDBytes+1)}
			return s
		}()}}, nil, recomputeSHA, 0, true},
		{"malformed hash", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{func() *services.SessionRuleSet {
			s := validSet(services.SessionRuleSet_KIND_MASKING, "m")
			s.SetHash = "ABC"
			return s
		}()}}, nil, recomputeSHA, 0, true},
		{"hash mismatch", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{func() *services.SessionRuleSet {
			s := validSet(services.SessionRuleSet_KIND_MASKING, "m")
			s.SetHash = hashOf([]byte("other"))
			return s
		}()}}, nil, recomputeSHA, 0, true},
		{
			"verifier error refuses", &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m")}}, nil,
			func(services.SessionRuleSet_Kind, []byte) (string, error) { return "", errors.New(canary) }, 0, true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(ctx, tt.in, tt.required, tt.recomp)
			if tt.wantErr {
				require.Error(t, err)
				assert.Empty(t, got)
				assert.NotContains(t, err.Error(), canary)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, tt.wantN)
		})
	}
}

func TestVerifyCopiesAndKeepsHash(t *testing.T) {
	in := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{validSet(services.SessionRuleSet_KIND_MASKING, "m")}}
	got, err := Verify(context.Background(), in, nil, recomputeSHA)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, hashOf([]byte("m")), got[0].Hash)
	got[0].Compiled[0] = 'X'
	assert.Equal(t, "m", string(in.RuleSets[0].CompiledSet), "verified copy must not alias the input")
}
