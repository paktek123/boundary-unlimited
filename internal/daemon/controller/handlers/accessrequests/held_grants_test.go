// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/auth"
	"github.com/paktek123/boundary-unlimited/internal/types/resource"
	"github.com/paktek123/boundary-unlimited/internal/types/scope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActor_GrantsAreExactRequestStrings(t *testing.T) {
	const proj = "p_1234567890"
	const target = "ttcp_1234567890"
	grants := map[string][]string{
		proj: {
			"ids=" + target + ";type=target;actions=read,authorize-session",
			"ids=*;type=access-request;actions=approve",
		},
	}
	r := &VerifiedActorResolver{
		verify: fake(auth.VerifyResults{UserId: "u_approver"}),
		aclOf:  aclWith(t, grants),
	}
	a, err := r.Actor(context.Background(), proj)
	require.NoError(t, err)
	assert.True(t, a.CanApprove)
	// The approver holds the target grant with its actions sorted, which is the
	// same normalised form the approval domain compares requests against.
	assert.ElementsMatch(t, []string{
		"ids=" + target + ";type=target;actions=authorize-session,read",
		"ids=*;type=access-request;actions=approve",
	}, a.Grants)
}

func TestAllGrantTypes_OnlyQueryableTypes(t *testing.T) {
	got := allGrantTypes(context.Background())
	assert.Contains(t, got, resource.Target)
	assert.Contains(t, got, resource.AccessRequest)
	// Controller has no scope.AllowedIn entry, so querying it would fail.
	assert.NotContains(t, got, resource.Controller)
	for _, rt := range got {
		_, err := scope.AllowedIn(context.Background(), rt)
		assert.NoError(t, err, rt.String())
	}
}

func TestActor_GrantsOnlyForRequestScope(t *testing.T) {
	const proj = "p_1234567890"
	const other = "p_0987654321"
	r := &VerifiedActorResolver{
		verify: fake(auth.VerifyResults{UserId: "u_approver"}),
		aclOf: aclWith(t, map[string][]string{
			other: {"ids=*;type=access-request;actions=approve"},
		}),
	}
	a, err := r.Actor(context.Background(), proj)
	require.NoError(t, err)
	assert.False(t, a.CanApprove)
	assert.Empty(t, a.Grants)
}
