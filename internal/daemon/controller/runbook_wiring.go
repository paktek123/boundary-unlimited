// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"errors"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers"
	"github.com/paktek123/boundary-unlimited/internal/daemon/controller/handlers/runbooks"
	"github.com/paktek123/boundary-unlimited/internal/db"
	"github.com/paktek123/boundary-unlimited/internal/event"
	pbs "github.com/paktek123/boundary-unlimited/internal/gen/controller/api/services"
	"github.com/paktek123/boundary-unlimited/internal/kms"
	"github.com/paktek123/boundary-unlimited/internal/runbook"
	runbookdb "github.com/paktek123/boundary-unlimited/internal/runbook/db"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// runbookSysEmitter publishes runbook write audit events as controller system
// events. It forwards only identifiers, the operation, the version and the
// timestamp (runbooks.WriteEvent has no script or free-text field).
type runbookSysEmitter struct {
	write func(ctx context.Context, op event.Op, msg string, args ...any)
}

var _ runbooks.Emitter = runbookSysEmitter{}

// Emit implements runbooks.Emitter. A missing writer is an error so that a
// write is never applied without an audit event.
func (e runbookSysEmitter) Emit(ctx context.Context, ev runbooks.WriteEvent) error {
	if e.write == nil {
		return errors.New("controller: runbook emitter has no writer")
	}
	e.write(ctx, "controller.runbookAudit", ev.Op,
		"runbook_id", ev.RunbookId,
		"scope_id", ev.ScopeId,
		"principal_id", ev.PrincipalId,
		"version", ev.Version,
		"at", ev.Timestamp.UTC().Format(time.RFC3339),
	)
	return nil
}

// runbookWrapper exposes GetRunbook, ListRunbooks, DeleteRunbook and the
// pin-only CreateRunbook and UpdateRunbook of the adapter. Each of those calls
// the adapter, which checks the explicit runbook grant (CreatePinned and
// UpdatePinned check the create and update actions). Run and the other RPCs
// stay Unimplemented: embedding the Unimplemented server guarantees that
// (Refs #279).
type runbookWrapper struct {
	pbs.UnimplementedRunbookServiceServer
	inner *runbooks.GRPCService
}

func (r runbookWrapper) GetRunbook(ctx context.Context, req *pbs.GetRunbookRequest) (*pbs.GetRunbookResponse, error) {
	resp, err := r.inner.GetRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) ListRunbooks(ctx context.Context, req *pbs.ListRunbooksRequest) (*pbs.ListRunbooksResponse, error) {
	resp, err := r.inner.ListRunbooks(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) CreateRunbook(ctx context.Context, req *pbs.CreateRunbookRequest) (*pbs.CreateRunbookResponse, error) {
	resp, err := r.inner.CreateRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) UpdateRunbook(ctx context.Context, req *pbs.UpdateRunbookRequest) (*pbs.UpdateRunbookResponse, error) {
	resp, err := r.inner.UpdateRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

func (r runbookWrapper) DeleteRunbook(ctx context.Context, req *pbs.DeleteRunbookRequest) (*pbs.DeleteRunbookResponse, error) {
	resp, err := r.inner.DeleteRunbook(ctx, req)
	return resp, toAPIStatusErr(err)
}

// apiStatusErr carries both a *handlers.ApiError, which the controller's
// errorInterceptor and the HTTP gateway turn into the right HTTP status, and
// the original gRPC status, so gRPC clients still see the same code.
type apiStatusErr struct {
	api *handlers.ApiError
	st  *status.Status
}

func (e apiStatusErr) Error() string              { return e.api.Error() }
func (e apiStatusErr) Unwrap() error              { return e.api }
func (e apiStatusErr) GRPCStatus() *status.Status { return e.st }

// toAPIStatusErr converts the gRPC status errors returned by the runbooks
// adapter into API errors. Without it the HTTP gateway reports every failure,
// including "unauthenticated" and "forbidden", as HTTP 500. The messages are
// the adapter's fixed strings, never request data.
// The default branch below forwards st.Message(); that is safe only because
// the adapter's messages are fixed strings, so keep it that way.
func toAPIStatusErr(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		st = status.New(codes.Internal, "internal error")
	}
	var base error
	switch st.Code() {
	case codes.Unauthenticated:
		base = handlers.UnauthenticatedError()
	case codes.PermissionDenied:
		base = handlers.ForbiddenError()
	default:
		base = handlers.ApiErrorWithCodeAndMessage(st.Code(), "%s", st.Message())
	}
	var api *handlers.ApiError
	if !errors.As(base, &api) {
		return err
	}
	return apiStatusErr{api: api, st: st}
}

// newRunbookServer builds the runbook server (get, list, delete and pin-only
// create/update). It returns nil when any dependency is missing (fail closed:
// the API is not registered).
func newRunbookServer(repo runbook.Repository, emit runbooks.Emitter, callers runbooks.CallerResolver) pbs.RunbookServiceServer {
	if repo == nil || emit == nil || callers == nil {
		return nil
	}
	svc, err := runbooks.NewService(repo, emit)
	if err != nil {
		return nil
	}
	g, err := runbooks.NewGRPCService(svc, callers)
	if err != nil {
		return nil
	}
	return runbookWrapper{inner: g}
}

// buildRunbookServer builds the DB-backed server. A failure is reported as a
// system event with a fixed reason and leaves the API unregistered.
func buildRunbookServer(ctx context.Context, rw *db.Db, k *kms.Kms) pbs.RunbookServiceServer {
	const op = "controller.buildRunbookServer"
	repo, err := runbookdb.NewRepository(ctx, rw, rw, k)
	if err != nil {
		event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "repository could not be built")
		return nil
	}
	srv := newRunbookServer(repo, runbookSysEmitter{write: event.WriteSysEvent}, runbooks.NewVerifiedCallerResolver())
	if srv == nil {
		event.WriteSysEvent(ctx, op, "runbook API not registered", "reason", "service could not be built")
	}
	return srv
}
