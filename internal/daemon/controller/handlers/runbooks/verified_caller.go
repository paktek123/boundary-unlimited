// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package runbooks

import (
	"context"
	"errors"

	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/auth"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers"
	"github.com/paktek123/boundary-unlimited/internal/types/action"
	"github.com/paktek123/boundary-unlimited/internal/types/resource"
	"github.com/paktek123/boundary-unlimited/internal/types/scope"
)

// errUnauthenticated is the fixed reason returned for every resolver failure.
// It never carries the underlying error, a grant string or a token so that
// nothing sensitive reaches logs or responses.
var errUnauthenticated = errors.New("runbooks: unauthenticated")

// anonymousUserId is the id of the anonymous user; it is never a runbook caller.
const anonymousUserId = "u_anon"

// verifyFunc matches auth.Verify. It is a field so tests can substitute a fake
// verifier without a database.
type verifyFunc func(ctx context.Context, typ resource.Type, opt ...auth.Option) auth.VerifyResults

// VerifiedCallerResolver is the controller's CallerResolver. It authenticates
// the request through auth.Verify and returns the verified ACL. Grants are
// never hand-built from GrantsForUser. Per-RPC decisions (Get/Delete on the
// stored scope, List on one explicit scope) are made by Service with
// Caller.ACL, and wildcard type or action grants never satisfy them because
// perms.ACL excludes runbooks from wildcard type grants.
//
// The resolver is not registered in the controller in this slice (see #320).
type VerifiedCallerResolver struct {
	verify verifyFunc
}

var _ CallerResolver = (*VerifiedCallerResolver)(nil)

// NewVerifiedCallerResolver returns a resolver backed by auth.Verify.
func NewVerifiedCallerResolver() *VerifiedCallerResolver {
	return &VerifiedCallerResolver{verify: auth.Verify}
}

// Caller authenticates the request context. Anonymous and recovery-token
// callers are refused, and every failure returns errUnauthenticated.
func (r *VerifiedCallerResolver) Caller(ctx context.Context) (Caller, error) {
	if r == nil || r.verify == nil {
		return Caller{}, errUnauthenticated
	}
	// auth.Verify both authenticates and authorizes one action on one resource.
	// This resolver only needs the identity and the user's grants: Service
	// decides each RPC against the runbook's stored scope. So it asks for the
	// list action recursively from global, which loads the user's grants in
	// every scope, and tolerates a Forbidden result (an authenticated user who
	// holds no runbook grant simply gets an ACL that allows nothing).
	res := r.verify(ctx, resource.Runbook,
		auth.WithScopeId(scope.Global.String()),
		auth.WithAction(action.List),
		auth.WithRecursive(true),
		auth.WithAnonymousUserNotAllowed(true),
		auth.WithRecoveryTokenNotAllowed(true),
	)
	if res.Error != nil && !errors.Is(res.Error, handlers.ForbiddenError()) {
		return Caller{}, errUnauthenticated
	}
	if res.UserId == "" || res.UserId == anonymousUserId {
		return Caller{}, errUnauthenticated
	}
	return Caller{UserId: res.UserId, ACL: res.ACL()}, nil
}
