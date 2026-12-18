// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package session

import (
	"testing"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSession_GetSessionRuleSets(t *testing.T) {
	t.Run("none delivered", func(t *testing.T) {
		s := &sess{resp: &pbs.LookupSessionResponse{}}
		assert.Nil(t, s.GetSessionRuleSets())
	})
	t.Run("returns a snapshot copy", func(t *testing.T) {
		orig := &pbs.SessionRuleSets{RuleSets: []*pbs.SessionRuleSet{{}}}
		s := &sess{resp: &pbs.LookupSessionResponse{SessionRuleSets: orig}}
		got := s.GetSessionRuleSets()
		require.NotNil(t, got)
		assert.NotSame(t, orig, got)
		assert.Len(t, got.GetRuleSets(), 1)

		// A later session update does not change a snapshot already taken.
		s.ApplySessionUpdate(&pbs.LookupSessionResponse{})
		assert.Len(t, got.GetRuleSets(), 1)
		assert.Nil(t, s.GetSessionRuleSets())
	})
}
