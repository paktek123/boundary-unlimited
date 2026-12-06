// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"crypto/x509"
	"net"
	"strconv"

	"github.com/hashicorp/boundary/internal/errors"
	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/hashicorp/boundary/internal/target/kubernetes"
	"google.golang.org/protobuf/types/known/anypb"
)

// maxSessionInputFieldLength bounds the ids, the upstream address and the server
// name in this builder. It is this package's own limit: the worker decoder in
// internal/daemon/worker/proxy/kube does not currently bound these fields, so
// there is no round-trip guarantee between the two yet.
const maxSessionInputFieldLength = 256

// maxSessionInputCAPEMLength bounds the CA bundle; it matches the 64 KiB stored
// bound on the target attribute.
const maxSessionInputCAPEMLength = 64 * 1024

// SessionInputArgs are the values from which the KubernetesSessionInput worker
// handler argument of a kubernetes session is built. It deliberately has no
// credential field: brokered credentials never travel in this message.
type SessionInputArgs struct {
	SessionId          string
	ConnectionId       string
	TargetId           string
	UpstreamAddress    string // host:port, resolved by the controller
	UpstreamCAPEM      string // from the stored target attribute, never the client
	UpstreamServerName string // from the stored target attribute, never the client
}

// caBundleParses reports whether the PEM bundle contains at least one X.509
// certificate that parses. Error text never includes the bundle itself.
func caBundleParses(pem string) bool {
	return x509.NewCertPool().AppendCertsFromPEM([]byte(pem))
}

// BuildSessionInput builds the KubernetesSessionInput worker handler argument
// and wraps it as the protocol context value. It fails closed: a missing id, a
// bad address, an empty CA bundle (system roots are never used) or a server
// name that is empty or not a plain DNS name return an error and no message.
// Error text is a fixed reason and never contains the CA bundle or any other
// field value.
//
// It is not called by AuthorizeSession yet, so nothing is enabled by it.
func BuildSessionInput(ctx context.Context, a SessionInputArgs) (*anypb.Any, error) {
	const op = "kubernetes.BuildSessionInput"
	fail := func(msg string) (*anypb.Any, error) {
		return nil, errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	for _, s := range []string{a.SessionId, a.ConnectionId, a.TargetId, a.UpstreamAddress, a.UpstreamServerName} {
		if len(s) > maxSessionInputFieldLength {
			return fail("kubernetes session input field is too large")
		}
	}
	switch {
	case a.SessionId == "":
		return fail("kubernetes session input has no session id")
	case a.ConnectionId == "":
		return fail("kubernetes session input has no connection id")
	case a.TargetId == "":
		return fail("kubernetes session input has no target id")
	case a.UpstreamCAPEM == "":
		return fail("kubernetes target has no CA certificate: system roots are never used")
	case len(a.UpstreamCAPEM) > maxSessionInputCAPEMLength:
		return fail("kubernetes target CA certificate is too large")
	case !caBundleParses(a.UpstreamCAPEM):
		return fail("kubernetes target CA certificate is not a valid PEM certificate bundle")
	case a.UpstreamServerName == "":
		return fail("kubernetes target has no tls server name")
	case kubernetes.ValidateTLSServerName(ctx, a.UpstreamServerName) != nil:
		// Checked again on read: the stored value is not trusted blindly.
		return fail("kubernetes target tls server name is not a valid DNS name")
	}
	host, port, err := net.SplitHostPort(a.UpstreamAddress)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || host == "" || perr != nil || n == 0 {
		return fail("kubernetes session input upstream address must be host:port")
	}
	in := &services.KubernetesSessionInput{
		SessionId:          a.SessionId,
		ConnectionId:       a.ConnectionId,
		TargetId:           a.TargetId,
		UpstreamAddress:    a.UpstreamAddress,
		UpstreamCaPem:      a.UpstreamCAPEM,
		UpstreamServerName: a.UpstreamServerName,
	}
	msg, err := anypb.New(in)
	if err != nil {
		return fail("kubernetes session input could not be encoded")
	}
	return msg, nil
}
