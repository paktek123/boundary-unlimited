// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"net"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy"
	"github.com/hashicorp/boundary/internal/errors"
	services "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"google.golang.org/protobuf/types/known/anypb"
)

// decodeKubernetesSessionInput is the fail-closed InputDecoder for the
// KubernetesSessionInput message. It accepts only a complete, non-secret
// input: the ids, a host:port API server address, a required CA bundle and a
// server name. Any missing or malformed field is an error, so the handler
// refuses the session before any byte is relayed.
//
// It is not installed as the default decoder (see decodeInput in register.go):
// the controller does not send this message yet, so every session stays
// refused until that slice and the decoder installation land together.
func decodeKubernetesSessionInput(ctx context.Context, _ proxy.DecryptFn, pb *anypb.Any) (SessionConfig, error) {
	const op = "kube.decodeKubernetesSessionInput"
	if pb == nil {
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "missing session input")
	}
	in := &services.KubernetesSessionInput{}
	if err := pb.UnmarshalTo(in); err != nil {
		return SessionConfig{}, errors.Wrap(ctx, err, op, errors.WithMsg("session input is not a KubernetesSessionInput"), errors.WithCode(errors.InvalidParameter))
	}
	switch {
	case in.GetSessionId() == "":
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "session id is empty")
	case in.GetConnectionId() == "":
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "connection id is empty")
	case in.GetTargetId() == "":
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "target id is empty")
	case in.GetUpstreamCaPem() == "":
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "upstream CA bundle is empty: system roots are never used")
	case in.GetUpstreamServerName() == "":
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "upstream server name is empty")
	}
	host, port, err := net.SplitHostPort(in.GetUpstreamAddress())
	if err != nil || host == "" || port == "" {
		return SessionConfig{}, errors.New(ctx, errors.InvalidParameter, op, "upstream address must be host:port")
	}
	return SessionConfig{
		Config: Config{
			Address:    in.GetUpstreamAddress(),
			CAPEM:      []byte(in.GetUpstreamCaPem()),
			ServerName: in.GetUpstreamServerName(),
		},
		ConnectionId: in.GetConnectionId(),
	}, nil
}
