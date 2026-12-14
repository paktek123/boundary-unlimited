// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"time"

	"github.com/hashicorp/boundary/internal/daemon/controller/common"
	sshhandler "github.com/hashicorp/boundary/internal/daemon/controller/handlers/targets/ssh"
	"github.com/hashicorp/boundary/internal/errors"
	pbs "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	intglobals "github.com/hashicorp/boundary/internal/globals"
	"github.com/hashicorp/boundary/internal/server"
	"github.com/hashicorp/boundary/internal/session"
	"google.golang.org/protobuf/types/known/anypb"
)

// SshFeatures says whether an ssh target needs the host key policy enforced.
// The zero value is SshFeaturesUnknown, which is treated as enabled.
type SshFeatures int

const (
	// SshFeaturesUnknown means the state could not be determined; it is
	// treated as enabled (fail closed).
	SshFeaturesUnknown SshFeatures = iota
	// SshFeaturesEnabled means credential injection or recording is on.
	SshFeaturesEnabled
	// SshFeaturesDisabled means neither injection nor recording is on.
	SshFeaturesDisabled
)

// SshTargetInfo is the stored state of an ssh target for a session. It is read
// only from the target, never from the request.
type SshTargetInfo struct {
	TargetId         string
	UpstreamAddress  string // host:port
	Features         SshFeatures
	RecordingEnabled bool
	PinnedHostKeys   []string
	HostCAs          []string
	Expiration       time.Time
}

// SshTargetLookup returns the stored ssh target state for a session id.
type SshTargetLookup interface {
	LookupSshTarget(ctx context.Context, sessionId string) (SshTargetInfo, error)
}

// SshProtocolContextFunc has the shape of getProtocolContext.
type SshProtocolContextFunc func(
	context.Context,
	*session.Repository,
	*server.Repository,
	common.WorkerAuthRepoStorageFactory,
	*pbs.AuthorizeConnectionRequest,
	[]string,
	string,
	intglobals.ControllerExtension,
) (*anypb.Any, error)

// NewSshProtocolContext builds a getProtocolContext hook for ssh targets from
// a lookup of the stored target. It is not wired into the worker service yet,
// so nothing is enabled by it.
//
// Behaviour: a target whose injection and recording state is explicitly off (and
// whose recording flag is off) is
// unchanged (nil context). Any other state, including unknown or a lookup
// error, requires a valid host key policy: an empty or invalid policy refuses
// with a fixed, id-free error. The policy, address and expiration come only
// from the lookup; the connection id is the one the controller just created.
func NewSshProtocolContext(lookup SshTargetLookup) SshProtocolContextFunc {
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
		const op = "handlers.NewSshProtocolContext"
		refuse := func() (*anypb.Any, error) {
			return nil, errors.New(ctx, errors.InvalidParameter, op, "ssh session input could not be built")
		}
		if lookup == nil || req == nil || req.GetSessionId() == "" {
			return refuse()
		}
		info, err := lookup.LookupSshTarget(ctx, req.GetSessionId())
		if err != nil {
			return refuse()
		}
		if info.Features == SshFeaturesDisabled && !info.RecordingEnabled {
			return nil, nil
		}
		pc, err := sshhandler.BuildSessionInput(ctx, sshhandler.SessionInputArgs{
			SessionId:        req.GetSessionId(),
			ConnectionId:     connectionId,
			TargetId:         info.TargetId,
			UpstreamAddress:  info.UpstreamAddress,
			PinnedHostKeys:   info.PinnedHostKeys,
			HostCAs:          info.HostCAs,
			RecordingEnabled: info.RecordingEnabled,
			Expiration:       info.Expiration,
		})
		if err != nil {
			return refuse()
		}
		return pc, nil
	}
}
