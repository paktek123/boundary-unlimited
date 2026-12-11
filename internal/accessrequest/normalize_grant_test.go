// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package accessrequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeGrant_ActionOrderAndSegmentOrderDoNotMatter(t *testing.T) {
	want := normalizeGrant("ids=ttcp_1;type=target;actions=authorize-session,read")
	for _, g := range []string{
		"ids=ttcp_1;type=target;actions=read,authorize-session",
		"type=target; ids=ttcp_1 ; actions=read,authorize-session",
		"  IDS=TTCP_1;TYPE=TARGET;ACTIONS=Authorize-Session,Read ",
	} {
		assert.Equal(t, want, normalizeGrant(g), g)
	}
	assert.NotEqual(t, want, normalizeGrant("ids=ttcp_1;type=target;actions=read"))
}
