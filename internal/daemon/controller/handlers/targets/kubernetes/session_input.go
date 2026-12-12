// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"net"
	"strconv"

	"github.com/hashicorp/boundary/internal/errors"
	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/hashicorp/boundary/internal/target/kubernetes"
	"google.golang.org/protobuf/types/known/anypb"
)

// maxSessionInputFieldLength bounds the ids and the address.
const maxSessionInputFieldLength = 256

// BuildSessionInput builds the KubernetesSessionInput worker handler argument
// for a session on t, wrapped as the protocol context value. The CA bundle and
// server name come only from the target's stored trust material
// (Target.TLSTrust): there is no argument through which a client could supply
// or override them. It fails closed: a missing id, an address that is not
// host:port, a target with no stored CA or no server name, or stored trust
// material that no longer validates all return an error and no message. Error
// text is a fixed reason and never contains certificate text. Nothing calls it
// from AuthorizeSession yet, so nothing is enabled by it.
func BuildSessionInput(ctx context.Context, t *kubernetes.Target, sessionId, connectionId, upstreamAddress string) (*anypb.Any, error) {
	const op = "kubernetes.BuildSessionInput"
	fail := func(msg string) (*anypb.Any, error) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	if t == nil {
		return fail("kubernetes session input has no target")
	}
	for _, s := range []string{sessionId, connectionId, t.GetPublicId(), upstreamAddress} {
		if len(s) > maxSessionInputFieldLength {
			return fail("kubernetes session input field is too large")
		}
	}
	switch {
	case sessionId == "":
		return fail("kubernetes session input has no session id")
	case connectionId == "":
		return fail("kubernetes session input has no connection id")
	case t.GetPublicId() == "":
		return fail("kubernetes session input has no target id")
	}
	host, port, err := net.SplitHostPort(upstreamAddress)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return fail("kubernetes session input upstream address must be host:port")
	}
	ca, name, err := t.TLSTrust(ctx)
	if err != nil {
		return fail("kubernetes target trust material is invalid")
	}
	if ca == "" {
		return fail("kubernetes target has no CA certificate: system roots are never used")
	}
	if name == "" {
		return fail("kubernetes target has no TLS server name")
	}
	msg, err := anypb.New(&services.KubernetesSessionInput{
		SessionId:          sessionId,
		ConnectionId:       connectionId,
		TargetId:           t.GetPublicId(),
		UpstreamAddress:    upstreamAddress,
		UpstreamCaPem:      ca,
		UpstreamServerName: name,
	})
	if err != nil {
		return fail("kubernetes session input could not be encoded")
	}
	return msg, nil
}
