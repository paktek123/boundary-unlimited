// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package accessrequests

import (
	"context"
	"errors"
	"sort"
	"strings"

	"github.com/paktek123/boundary-unlimited/globals"
	"github.com/paktek123/boundary-unlimited/internal/accessrequest"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/auth"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers"
	"github.com/paktek123/boundary-unlimited/internal/perms"
	"github.com/paktek123/boundary-unlimited/internal/types/action"
	"github.com/paktek123/boundary-unlimited/internal/types/resource"
	"github.com/paktek123/boundary-unlimited/internal/types/scope"
)

// errUnauthenticated is the fixed reason for every resolver failure. It never
// carries the underlying error, a grant string or a token.
var errUnauthenticated = errors.New("accessrequests: unauthenticated")

// anonymousUserId is the anonymous user; it is never an access request actor.
const anonymousUserId = "u_anon"

// anyRequestId is a placeholder id used to evaluate the approve action against
// grants of the form ids=*;type=access-request;actions=approve (the grant
// parser does not accept ids of a specific access request, so ids=* is the only
// form). The domain still re-checks the decision.
const anyRequestId = "ar_0000000000"

// verifyFunc matches auth.Verify; a field so tests can use a fake verifier.
type verifyFunc func(ctx context.Context, typ resource.Type, opt ...auth.Option) auth.VerifyResults

// VerifiedActorResolver is the ActorResolver backed by auth.Verify. Actor.Id
// comes from the verified result and Actor.CanApprove is true only when the
// verified ACL authorizes the explicit approve action on the given (stored)
// scope. Wildcard type or action grants never authorize it because perms.ACL
// excludes access requests from wildcard grants. Self-approval stays refused
// by the domain. It is not registered in the controller in this slice.
type VerifiedActorResolver struct {
	verify verifyFunc
	// aclOf extracts the verified ACL; a field so tests can supply grants.
	aclOf func(res *auth.VerifyResults) perms.ACL
}

var _ ActorResolver = (*VerifiedActorResolver)(nil)

// NewVerifiedActorResolver returns a resolver backed by auth.Verify.
func NewVerifiedActorResolver() *VerifiedActorResolver {
	return &VerifiedActorResolver{verify: auth.Verify, aclOf: (*auth.VerifyResults).ACL}
}

// Actor authenticates the request. An empty scopeId authenticates only.
// Anonymous and recovery-token callers are refused; every failure returns
// errUnauthenticated.
func (r *VerifiedActorResolver) Actor(ctx context.Context, scopeId string) (accessrequest.Actor, error) {
	if r == nil || r.verify == nil {
		return accessrequest.Actor{}, errUnauthenticated
	}
	// Ask for list recursively from global to load the user's grants; a
	// Forbidden result for an identified user just means no access request
	// grant, so the ACL allows nothing.
	// Grants of every type are loaded so the approver can hold the exact
	// strings a request names (for example a target grant). CanApprove is still
	// decided only by the access-request approve grant, so this widens nothing.
	res := r.verify(ctx, resource.AccessRequest,
		auth.WithScopeId(scope.Global.String()),
		auth.WithAction(action.List),
		auth.WithRecursive(true),
		auth.WithAnonymousUserNotAllowed(true),
		auth.WithRecoveryTokenNotAllowed(true),
		auth.WithFetchAdditionalResourceGrants(allGrantTypes(ctx)...),
	)
	if res.Error != nil && !errors.Is(res.Error, handlers.ForbiddenError()) {
		return accessrequest.Actor{}, errUnauthenticated
	}
	if res.UserId == "" || res.UserId == anonymousUserId {
		return accessrequest.Actor{}, errUnauthenticated
	}
	actor := accessrequest.Actor{Id: res.UserId}
	if scopeId == "" {
		return actor, nil
	}
	aclOf := r.aclOf
	if aclOf == nil {
		aclOf = (*auth.VerifyResults).ACL
	}
	acl := aclOf(&res)
	actor.CanApprove = acl.Allowed(perms.Resource{
		ScopeId: scopeId,
		Id:      anyRequestId,
		Type:    resource.AccessRequest,
	}, action.Approve, res.UserId).Authorized
	actor.Grants = heldGrantStrings(acl, scopeId)
	userId, parentScopeId := res.UserId, r.parentScopeId(ctx, scopeId)
	actor.Covers = func(grant string) bool {
		return coversGrant(ctx, acl, userId, scopeId, parentScopeId, grant)
	}
	return actor, nil
}

// parentScopeId returns the parent of scopeId, which the ACL needs to apply
// grants made on a parent scope's children. It returns "" when unknown, so
// those grants are then ignored (fail closed).
func (r *VerifiedActorResolver) parentScopeId(ctx context.Context, scopeId string) string {
	if scopeId == scope.Global.String() {
		return ""
	}
	res := r.verify(ctx, resource.AccessRequest,
		auth.WithScopeId(scopeId),
		auth.WithAction(action.List),
		auth.WithAnonymousUserNotAllowed(true),
		auth.WithRecoveryTokenNotAllowed(true),
	)
	if res.Scope == nil || res.Scope.Id != scopeId {
		return ""
	}
	return res.Scope.ParentScopeId
}

// coversGrant reports whether acl allows every action on every resource id that
// grant names, in scopeId. Approved grants are only ever applied inside the
// request's scope, so that is the only scope checked. Only grants that name
// concrete ids and concrete actions on those resources are judged; anything
// else (all ids, all actions, no id, a child type pinned to a parent id, output
// fields, templates or a string that does not parse) returns false and so needs
// an exact match.
func coversGrant(ctx context.Context, acl perms.ACL, userId, scopeId, parentScopeId, grant string) bool {
	if strings.Contains(grant, "{{") {
		return false
	}
	parsed, err := perms.Parse(ctx, perms.GrantTuple{RoleScopeId: scopeId, GrantScopeId: scopeId, Grant: grant})
	if err != nil {
		return false
	}
	entries := perms.NewACL(parsed).DirectScopeGrantMap()[scopeId]
	if len(entries) == 0 {
		return false
	}
	for _, g := range entries {
		if g.Id == "" || g.Id == "*" || len(g.ActionSet) == 0 || g.ActionSet[action.All] {
			return false
		}
		if _, has := g.OutputFields.Fields(); has {
			return false
		}
		typ := globals.ResourceInfoFromPrefix(g.Id).Type
		if typ == resource.Unknown || (g.Type != resource.Unknown && g.Type != typ) {
			return false
		}
		for act := range g.ActionSet {
			want := perms.Resource{ScopeId: scopeId, ParentScopeId: parentScopeId, Id: g.Id, Type: typ}
			if !acl.Allowed(want, act, userId).Authorized {
				return false
			}
		}
	}
	return true
}

// allGrantTypes lists the resource types that can appear in a grant, from
// scope through access-request. The constants are contiguous in
// internal/types/resource. A type that scope.AllowedIn rejects (for example
// controller) cannot be queried for grants, so it is skipped rather than
// failing every approval.
func allGrantTypes(ctx context.Context) []resource.Type {
	var out []resource.Type
	for t := resource.Scope; t <= resource.AccessRequest; t++ {
		if _, err := scope.AllowedIn(ctx, t); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out
}

// heldGrantStrings returns the canonical grant strings the verified ACL holds
// for scopeId: grants scoped directly to scopeId and grants that apply to every
// descendant of global. The approval domain requires the approver to hold each
// requested grant as the exact same string, so the approver's strings use the
// same form as requests (ids=<id>;type=<type>;actions=<sorted list>). Grants
// scoped to an ancestor of scopeId are not included, so the approver fails
// closed in that case.
func heldGrantStrings(acl perms.ACL, scopeId string) []string {
	var all []perms.AclGrant
	all = append(all, acl.DirectScopeGrantMap()[scopeId]...)
	all = append(all, acl.DescendantsGrants()...)
	seen := make(map[string]struct{}, len(all))
	out := make([]string, 0, len(all))
	for _, g := range all {
		if len(g.ActionSet) == 0 {
			// Output-field-only grants do not authorize any grant string.
			continue
		}
		_, names := g.Actions()
		sort.Strings(names)
		id := g.Id
		if id == "" {
			id = "*"
		}
		s := "ids=" + id + ";type=" + g.Type.String() + ";actions=" + strings.Join(names, ",")
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// Allowed reports whether the verified ACL holds the explicit grant for act on
// access requests in scopeId. Wildcard type or action grants never authorize
// it (perms.ACL excludes access requests from wildcards). Every failure,
// including an unauthenticated caller, returns false.
func (r *VerifiedActorResolver) Allowed(ctx context.Context, scopeId string, act action.Type) bool {
	if r == nil || r.verify == nil || scopeId == "" {
		return false
	}
	res := r.verify(ctx, resource.AccessRequest,
		auth.WithScopeId(scope.Global.String()),
		auth.WithAction(action.List),
		auth.WithRecursive(true),
		auth.WithAnonymousUserNotAllowed(true),
		auth.WithRecoveryTokenNotAllowed(true),
	)
	if res.Error != nil && !errors.Is(res.Error, handlers.ForbiddenError()) {
		return false
	}
	if res.UserId == "" || res.UserId == anonymousUserId {
		return false
	}
	aclOf := r.aclOf
	if aclOf == nil {
		aclOf = (*auth.VerifyResults).ACL
	}
	acl := aclOf(&res)
	return acl.Allowed(perms.Resource{
		ScopeId: scopeId,
		Id:      anyRequestId,
		Type:    resource.AccessRequest,
	}, act, res.UserId).Authorized
}
