// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package rulesource

import (
	"reflect"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLookupSessionResponseCarriesRuleSets checks the optional carrier field on
// the worker-facing LookupSessionResponse: it round-trips a payload built by
// SessionRuleSets, is nil when unset, and is tagged public (the payload holds
// no credential; compiled bytes are never logged by the callers).
func TestLookupSessionResponseCarriesRuleSets(t *testing.T) {
	t.Parallel()

	var unset services.LookupSessionResponse
	assert.Nil(t, unset.GetSessionRuleSets(), "absent by default so required targets stay refused")

	payload := &services.SessionRuleSets{RuleSets: []*services.SessionRuleSet{
		{Kind: services.SessionRuleSet_KIND_MASKING, CompiledSet: []byte("x"), SetHash: "h"},
	}}
	resp := &services.LookupSessionResponse{SessionRuleSets: payload}
	require.Len(t, resp.GetSessionRuleSets().GetRuleSets(), 1)
	assert.Equal(t, services.SessionRuleSet_KIND_MASKING, resp.GetSessionRuleSets().GetRuleSets()[0].GetKind())

	f, ok := reflect.TypeOf(services.LookupSessionResponse{}).FieldByName("SessionRuleSets")
	require.True(t, ok)
	assert.Contains(t, string(f.Tag), `class:"public"`)
}
