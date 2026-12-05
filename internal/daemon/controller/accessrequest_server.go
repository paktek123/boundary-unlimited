// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/hashicorp/boundary/internal/accessrequest"
	"github.com/hashicorp/boundary/internal/cmd/config"
	accessrequestshandler "github.com/hashicorp/boundary/internal/daemon/controller/handlers/accessrequests"
	"github.com/hashicorp/boundary/internal/db"
	"github.com/hashicorp/boundary/internal/event"
	pbs "github.com/hashicorp/boundary/internal/gen/controller/api/services"
	"github.com/hashicorp/boundary/internal/kms"
)

// buildAccessRequestServer builds the access-request API service. It returns
// nil, which leaves the API unregistered (fail closed), when the access_requests
// stanza is absent or disabled, its policy is invalid, or any dependency cannot
// be built. Every RPC still requires an explicit access_requests:* grant in the
// adapter. No notifier is wired in this slice (see #346), so no notification is
// sent; the request flow does not depend on one.
func buildAccessRequestServer(ctx context.Context, rw *db.Db, k *kms.Kms, ar *config.AccessRequestsConfig) pbs.AccessRequestServiceServer {
	const op = "controller.buildAccessRequestServer"
	if ar == nil || !ar.Enabled {
		return nil
	}
	policy, ok, err := newAccessRequestPolicy(ar.Enabled, ar.MaxTTL)
	if err != nil || !ok {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "invalid policy")
		return nil
	}
	repo, err := accessrequest.NewDBRepository(ctx, rw, rw, k)
	if err != nil {
		// Fixed reason only: the underlying error is never printed.
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "repository could not be built")
		return nil
	}
	core, err := accessrequest.NewService(accessrequest.ServiceConfig{
		Repo:   repo,
		Policy: policy,
		Audit:  accessRequestSysEmitter{write: event.WriteSysEvent},
		Clock:  accessrequest.SystemClock{},
		NewId:  func() (string, error) { return db.NewPublicId(ctx, "ar") },
	})
	if err != nil {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "service could not be built")
		return nil
	}
	srv, err := accessrequestshandler.NewService(core, repo, accessrequestshandler.NewVerifiedActorResolver())
	if err != nil {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "handler could not be built")
		return nil
	}
	return srv
}
