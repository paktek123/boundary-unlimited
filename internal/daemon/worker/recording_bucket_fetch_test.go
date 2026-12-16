// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type fakeSessionLookupClient struct {
	req  *services.LookupSessionRequest
	resp *services.LookupSessionResponse
	err  error
}

func (f *fakeSessionLookupClient) LookupSession(_ context.Context, in *services.LookupSessionRequest, _ ...grpc.CallOption) (*services.LookupSessionResponse, error) {
	f.req = in
	return f.resp, f.err
}

func TestNewSessionLookupFunc(t *testing.T) {
	ctx := context.Background()
	t.Run("sends the worker id and returns the response", func(t *testing.T) {
		want := &services.LookupSessionResponse{}
		f := &fakeSessionLookupClient{resp: want}
		got, err := NewSessionLookupFunc(f, "w_1234567890")(ctx, "s_1234567890")
		require.NoError(t, err)
		require.Same(t, want, got)
		require.Equal(t, "s_1234567890", f.req.GetSessionId())
		require.Equal(t, "w_1234567890", f.req.GetWorkerId())
	})
	t.Run("fails closed without calling the controller", func(t *testing.T) {
		f := &fakeSessionLookupClient{resp: &services.LookupSessionResponse{}}
		_, err := NewSessionLookupFunc(nil, "w_1")(ctx, "s_1")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
		var typedNil *fakeSessionLookupClient
		_, err = NewSessionLookupFunc(typedNil, "w_1")(ctx, "s_1")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
		_, err = NewSessionLookupFunc(f, "")(ctx, "s_1")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
		_, err = NewSessionLookupFunc(f, "w_1")(ctx, "")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
		require.Nil(t, f.req)
	})
	t.Run("controller error is replaced with a fixed error", func(t *testing.T) {
		f := &fakeSessionLookupClient{err: errors.New("canary-controller-text")}
		_, err := NewSessionLookupFunc(f, "w_1")(ctx, "s_1")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
		require.NotContains(t, err.Error(), "canary-controller-text")
	})
	t.Run("nil response is refused", func(t *testing.T) {
		_, err := NewSessionLookupFunc(&fakeSessionLookupClient{}, "w_1")(ctx, "s_1")
		require.ErrorIs(t, err, ErrNoRecordingBucket)
	})
}

// The real controller session client satisfies the adapter's interface.
var _ sessionLookupClient = services.SessionServiceClient(nil)
