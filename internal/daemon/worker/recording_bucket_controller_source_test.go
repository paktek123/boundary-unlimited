// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const controllerCanary = "canary-controller-bucket-secret"

type closableSession struct{ RecordingBucketSession }

func goodBucketResponse() *services.LookupSessionResponse {
	return &services.LookupSessionResponse{RecordingBucket: &services.RecordingBucket{
		StorageBucketId: "sb_1234567890", Secret: []byte(controllerCanary),
		BucketName: "bkt", BucketPrefix: "pre/", StoragePluginId: "pl_1234567890",
	}}
}

func TestNewControllerBucketSource(t *testing.T) {
	ctx := context.Background()

	t.Run("lookup then open with the secret, released after open", func(t *testing.T) {
		f := &fakeSessionLookupClient{resp: goodBucketResponse()}
		var seen SessionBucketRef
		var secretDuringOpen string
		open := func(_ context.Context, ref SessionBucketRef) (RecordingBucketSession, error) {
			seen = ref
			secretDuringOpen = string(ref.Secret)
			return closableSession{}, nil
		}
		bs, err := NewControllerBucketSource(f, "w_1234567890", open).Open(ctx, "s_1234567890")
		_ = bs
		require.NoError(t, err)
		assert.Equal(t, "w_1234567890", f.req.GetWorkerId())
		assert.Equal(t, "sb_1234567890", seen.BucketId)
		assert.Equal(t, controllerCanary, secretDuringOpen)
		assert.Equal(t, make([]byte, len(controllerCanary)), seen.Secret, "secret must be zeroed after open")
		for _, v := range []string{"%v", "%+v", "%#v", "%s"} {
			assert.NotContains(t, fmt.Sprintf(v, seen), controllerCanary)
		}
	})

	t.Run("fails closed", func(t *testing.T) {
		noOpen := func(context.Context, SessionBucketRef) (RecordingBucketSession, error) {
			t.Fatal("opener must not run")
			return nil, nil
		}
		missing := goodBucketResponse()
		missing.RecordingBucket.Secret = nil
		for name, src := range map[string]RecordingBucketSource{
			"nil client":     NewControllerBucketSource(nil, "w_1", noOpen),
			"empty worker":   NewControllerBucketSource(&fakeSessionLookupClient{resp: goodBucketResponse()}, "", noOpen),
			"controller err": NewControllerBucketSource(&fakeSessionLookupClient{err: errors.New(controllerCanary)}, "w_1", noOpen),
			"missing secret": NewControllerBucketSource(&fakeSessionLookupClient{resp: missing}, "w_1", noOpen),
			"no bucket":      NewControllerBucketSource(&fakeSessionLookupClient{resp: &services.LookupSessionResponse{}}, "w_1", noOpen),
			"nil opener":     NewControllerBucketSource(&fakeSessionLookupClient{resp: goodBucketResponse()}, "w_1", nil),
		} {
			t.Run(name, func(t *testing.T) {
				bs, err := src.Open(ctx, "s_1")
				require.ErrorIs(t, err, ErrRecordingBucketUnavailable)
				assert.Nil(t, bs)
				assert.NotContains(t, err.Error(), controllerCanary)
			})
		}
	})
}
