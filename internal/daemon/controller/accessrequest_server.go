// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"

	"github.com/paktek123/boundary-unlimited/internal/accessrequest"
	"github.com/paktek123/boundary-unlimited/internal/cmd/config"
	accessrequestshandler "github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/accessrequests"
	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/event"
	pbs "github.com/paktek123/boundary-unlimited/internal/gen/controller/api/services"
	"github.com/paktek123/boundary-unlimited/internal/kms"
	"github.com/paktek123/boundary-unlimited/internal/notify"
	"github.com/paktek123/boundary-unlimited/internal/notify/sender"
)

// buildAccessRequestServer builds the access-request API service. It returns
// nil, which leaves the API unregistered (fail closed), when the access_requests
// stanza is absent or disabled, its policy is invalid, or any dependency cannot
// be built. Every RPC still requires an explicit access_requests:* grant in the
// adapter. When notifier destinations are configured, the same fan-out that
// startup builds is handed to the Service. If the fan-out cannot be built the
// API is not registered either (fail closed), so an operator never runs with
// a notifier that silently sends nothing. Notification failures never change
// request state.
func buildAccessRequestServer(ctx context.Context, rw *db.Db, k *kms.Kms, ar *config.AccessRequestsConfig, notifiers []sender.Destination) pbs.AccessRequestServiceServer {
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
	notifier, ok := buildAccessRequestNotifier(ctx, notifiers, sender.Deps{}, sender.DefaultSecretResolver)
	if !ok {
		event.WriteSysEvent(ctx, op, "access request API not registered", "reason", "notifier could not be built")
		return nil
	}
	core, err := accessrequest.NewService(accessrequest.ServiceConfig{
		Repo:     repo,
		Policy:   policy,
		Audit:    accessRequestSysEmitter{write: event.WriteSysEvent},
		Clock:    accessrequest.SystemClock{},
		NewId:    func() (string, error) { return db.NewPublicId(ctx, "ar") },
		Notifier: notifier,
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

// buildAccessRequestNotifier builds the access request notifier from the
// configured destinations. No destinations yields (nil, true): there is
// nothing to notify. Any failure to build the fan-out returns (nil, false) so
// the caller refuses to register the API. The error text is never returned.
func buildAccessRequestNotifier(ctx context.Context, dests []sender.Destination, deps sender.Deps, resolver sender.SecretResolver) (accessrequest.Notifier, bool) {
	if len(dests) == 0 {
		return nil, true
	}
	fanOut, err := buildNotifier(ctx, dests, deps, 0, resolver)
	if err != nil || fanOut == nil {
		return nil, false
	}
	adapter, err := notify.NewAccessRequestNotifier(fanOut)
	if err != nil {
		return nil, false
	}
	return adapter, true
}
