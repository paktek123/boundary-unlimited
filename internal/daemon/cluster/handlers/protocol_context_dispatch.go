// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/paktek123/hadd/globals"
	"github.com/paktek123/hadd/internal/daemon/controller/common"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	intglobals "github.com/paktek123/hadd/internal/globals"
	"github.com/paktek123/hadd/internal/server"
	"github.com/paktek123/hadd/internal/session"
	"google.golang.org/protobuf/types/known/anypb"
)

// ProtocolContextFunc has the shape of getProtocolContext.
type ProtocolContextFunc = SshProtocolContextFunc

// SessionSubtypeLookup returns the target subtype of a session, read from the
// stored target, never from the request.
type SessionSubtypeLookup func(ctx context.Context, sessionId string) (globals.Subtype, error)

// NewProtocolContextDispatcher returns a getProtocolContext hook that picks the
// per-protocol hook by the stored target subtype. It exists because the ssh
// hook refuses anything it cannot read as an ssh target: installed directly it
// would refuse tcp and rdp sessions.
//
// Behaviour: a subtype with a hook in byType runs that hook. A subtype
// without a hook, and only the subtypes in noContext (tcp, rdp, ... which need
// no protocol context), returns nil, nil like noProtocolContext. Any other
// subtype, a subtype lookup error or a missing lookup refuses with a fixed,
// id-free error, so a new target type cannot silently run without the context
// its worker handler requires. Nothing installs it yet, so nothing is enabled
// by it.
func NewProtocolContextDispatcher(
	subtype SessionSubtypeLookup,
	byType map[globals.Subtype]ProtocolContextFunc,
	noContext ...globals.Subtype,
) ProtocolContextFunc {
	none := make(map[globals.Subtype]struct{}, len(noContext))
	for _, s := range noContext {
		none[s] = struct{}{}
	}
	return func(
		ctx context.Context,
		sessRepo *session.Repository,
		serverRepo *server.Repository,
		workerAuthFactory common.WorkerAuthRepoStorageFactory,
		req *pbs.AuthorizeConnectionRequest,
		workerKeyIds []string,
		connectionId string,
		ext intglobals.ControllerExtension,
	) (*anypb.Any, error) {
		const op = "handlers.NewProtocolContextDispatcher"
		refuse := func() (*anypb.Any, error) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "protocol context could not be built")
		}
		if subtype == nil || req == nil || req.GetSessionId() == "" {
			return refuse()
		}
		st, err := subtype(ctx, req.GetSessionId())
		if err != nil {
			return refuse()
		}
		if h := byType[st]; h != nil {
			return h(ctx, sessRepo, serverRepo, workerAuthFactory, req, workerKeyIds, connectionId, ext)
		}
		if _, ok := none[st]; ok {
			return nil, nil
		}
		return refuse()
	}
}
