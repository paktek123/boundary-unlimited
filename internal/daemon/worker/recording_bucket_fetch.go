// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"

	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"google.golang.org/grpc"
)

// sessionLookupClient is the part of services.SessionServiceClient that the
// recording bucket lookup needs. A fake can stand in for it in tests.
type sessionLookupClient interface {
	LookupSession(ctx context.Context, in *services.LookupSessionRequest, opts ...grpc.CallOption) (*services.LookupSessionResponse, error)
}

// NewSessionLookupFunc adapts a controller session client to a
// SessionLookupFunc for NewLookupSessionBucketLookup. Every request names this
// worker, so the controller can hand the bucket credential to the requesting
// worker only. It fails closed: a nil client, an empty worker id or an empty
// session id returns ErrNoRecordingBucket without calling the controller, and
// a controller error is replaced by ErrNoRecordingBucket so no response text
// reaches callers or logs. Nothing calls it yet.
func NewSessionLookupFunc(client sessionLookupClient, workerId string) SessionLookupFunc {
	return func(ctx context.Context, sessionId string) (*services.LookupSessionResponse, error) {
		if client == nil || workerId == "" || sessionId == "" {
			return nil, ErrNoRecordingBucket
		}
		resp, err := client.LookupSession(ctx, &services.LookupSessionRequest{SessionId: sessionId, WorkerId: workerId})
		if err != nil || resp == nil {
			return nil, ErrNoRecordingBucket
		}
		return resp, nil
	}
}
