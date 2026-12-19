// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/internal/daemon/controller/common"
	kubehandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/kubernetes"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	"google.golang.org/protobuf/types/known/anypb"
)

// KubernetesTargetInfo is the stored state of a kubernetes target for a
// session. It is read only from the target, never from the request.
type KubernetesTargetInfo struct {
	Target          *kubernetes.Target
	UpstreamAddress string // host:port of the API server
}

// KubernetesTargetLookup returns the stored kubernetes target state for a
// session id. A session that is not for a kubernetes target returns
// found=false.
type KubernetesTargetLookup interface {
	LookupKubernetesTarget(ctx context.Context, sessionId string) (info KubernetesTargetInfo, found bool, err error)
}

// KubernetesProtocolContextFunc has the shape of getProtocolContext.
type KubernetesProtocolContextFunc func(
	context.Context,
	*session.Repository,
	*server.Repository,
	common.WorkerAuthRepoStorageFactory,
	*pbs.AuthorizeConnectionRequest,
	[]string,
	string,
	intglobals.ControllerExtension,
) (*anypb.Any, error)

// NewKubernetesProtocolContext builds a getProtocolContext hook for kubernetes
// targets from a lookup of the stored target. It is not wired into the worker
// service yet, so nothing is enabled by it.
//
// A session that is not for a kubernetes target (found=false) is unchanged
// (nil context). For a kubernetes target, a lookup error, a missing target or
// stored trust material that does not validate refuses with a fixed, id-free
// error. The address and the CA/server name come only from the lookup; the
// connection id is the one the controller just created.
func NewKubernetesProtocolContext(lookup KubernetesTargetLookup) KubernetesProtocolContextFunc {
	return func(
		ctx context.Context,
		_ *session.Repository,
		_ *server.Repository,
		_ common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		_ []string,
		connectionId string,
		_ intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.NewKubernetesProtocolContext"
		refuse := func() (*anypb.Any, error) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "kubernetes session input could not be built")
		}
		if lookup == nil || req == nil || req.GetSessionId() == "" {
			return refuse()
		}
		info, found, err := lookup.LookupKubernetesTarget(ctx, req.GetSessionId())
		if err != nil {
			return refuse()
		}
		if !found {
			return nil, nil
		}
		pc, err := kubehandler.BuildSessionInput(ctx, info.Target, req.GetSessionId(), connectionId, info.UpstreamAddress)
		if err != nil {
			return refuse()
		}
		return pc, nil
	}
}
