// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"testing"

	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/auth"
	"github.com/paktek123/boundary-unlimited/internal/perms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoversGrant(t *testing.T) {
	const (
		proj  = "p_1234567890"
		other = "p_0987654321"
		org   = "o_1234567890"
		tgt   = "ttcp_1234567890"
		tgt2  = "ttcp_ABCDEFGHIJ"
		want  = "ids=" + tgt + ";type=target;actions=authorize-session"
	)
	acl := func(scopeId string, grants ...string) perms.ACL {
		return aclWith(t, map[string][]string{scopeId: grants})(&auth.VerifyResults{})
	}
	allTargets := acl(proj, "ids=*;type=target;actions=authorize-session")
	one := acl(proj, "ids="+tgt+";type=target;actions=authorize-session,read")
	admin := acl(proj, "ids=*;type=*;actions=*")

	cases := []struct {
		name  string
		acl   perms.ACL
		grant string
		want  bool
	}{
		{"all targets covers one", allTargets, want, true},
		{"extra action covers fewer", one, want, true},
		{"full admin covers one", admin, want, true},
		{"id without type", allTargets, "ids=" + tgt + ";actions=authorize-session", true},
		{"two ids, both held", allTargets, "ids=" + tgt + "," + tgt2 + ";actions=authorize-session", true},
		{"two ids, one held", one, "ids=" + tgt + "," + tgt2 + ";actions=authorize-session", false},
		{"other target", one, "ids=" + tgt2 + ";type=target;actions=authorize-session", false},
		{"action not held", allTargets, "ids=" + tgt + ";actions=authorize-session,delete", false},
		{"grant in another scope", acl(other, "ids=*;type=*;actions=*"), want, false},
		{"no permissions", perms.NewACL(), want, false},
		{"all ids requested", admin, "ids=*;type=target;actions=authorize-session", false},
		{"all actions requested", admin, "ids=" + tgt + ";actions=*", false},
		{"collection grant requested", admin, "type=target;actions=create", false},
		{"output fields requested", admin, "ids=" + tgt + ";actions=read;output_fields=id", false},
		{"template requested", admin, "ids={{.User.Id}};actions=read", false},
		{"unparseable", admin, "nonsense", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := coversGrant(context.Background(), tc.acl, "u_approver", proj, org, tc.grant)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCoversGrant_ChildrenOfParentScope(t *testing.T) {
	const proj, org = "p_1234567890", "o_1234567890"
	g, err := perms.Parse(context.Background(), perms.GrantTuple{
		RoleScopeId: org, GrantScopeId: "children", Grant: "ids=*;type=target;actions=authorize-session",
	})
	require.NoError(t, err)
	acl := perms.NewACL(g)
	const want = "ids=ttcp_1234567890;actions=authorize-session"
	assert.True(t, coversGrant(context.Background(), acl, "u_approver", proj, org, want))
	// Without a known parent scope the children grant is ignored.
	assert.False(t, coversGrant(context.Background(), acl, "u_approver", proj, "", want))
}
