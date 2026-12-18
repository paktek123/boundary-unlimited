// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const canarySecret = "canary-bucket-secret-value"

type fakeBucketSource struct {
	calls int
	data  *RecordingBucketData
	err   error
}

func (f *fakeBucketSource) LookupRecordingBucket(context.Context, string) (*RecordingBucketData, error) {
	f.calls++
	return f.data, f.err
}

func okState() *plugin.StorageBucketCredentialState {
	return &plugin.StorageBucketCredentialState{State: &plugin.Permissions{
		Write: &plugin.Permission{State: plugin.StateType_STATE_TYPE_OK},
	}}
}

func allowedInput() RecordingBucketGateInput {
	return RecordingBucketGateInput{
		TargetRequiresRecording: true, SessionActive: true,
		SessionWorkerId: "w_1", RequestingWorkerId: "w_1",
		BucketId: "sb_1", BucketState: okState(),
	}
}

func goodData() *RecordingBucketData {
	return &RecordingBucketData{BucketId: "sb_1", Name: "b", Prefix: "p/", PluginId: "pl_1", State: okState(), Secret: []byte(canarySecret)}
}

func TestRecordingBucketForWorkerGateRefusesNeverCallsSource(t *testing.T) {
	cases := map[string]func(*RecordingBucketGateInput){
		"not recording":   func(in *RecordingBucketGateInput) { in.TargetRequiresRecording = false },
		"wrong worker":    func(in *RecordingBucketGateInput) { in.RequestingWorkerId = "w_2" },
		"inactive":        func(in *RecordingBucketGateInput) { in.SessionActive = false },
		"unhealthy":       func(in *RecordingBucketGateInput) { in.BucketState = &plugin.StorageBucketCredentialState{} },
		"no bucket state": func(in *RecordingBucketGateInput) { in.BucketState = nil },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			src := &fakeBucketSource{data: goodData()}
			in := allowedInput()
			mut(&in)
			got, err := recordingBucketForWorker(context.Background(), in, src)
			require.NoError(t, err)
			assert.Nil(t, got)
			assert.Equal(t, 0, src.calls)
		})
	}
}

func TestRecordingBucketForWorkerAllowed(t *testing.T) {
	src := &fakeBucketSource{data: goodData()}
	got, err := recordingBucketForWorker(context.Background(), allowedInput(), src)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, 1, src.calls)
	assert.Equal(t, "sb_1", got.GetStorageBucketId())
	assert.Equal(t, canarySecret, string(got.GetSecret()))
	assert.Equal(t, "b", got.GetBucketName())
	assert.Equal(t, "p/", got.GetBucketPrefix())
	assert.Equal(t, "pl_1", got.GetStoragePluginId())
	// The result owns its copy of the secret.
	src.data.Secret[0] = 'X'
	assert.Equal(t, canarySecret, string(got.GetSecret()))
}

func TestRecordingBucketForWorkerFailsClosed(t *testing.T) {
	bad := goodData()
	bad.BucketId = "sb_other"
	empty := goodData()
	empty.Secret = nil
	unhealthy := goodData()
	unhealthy.State = &plugin.StorageBucketCredentialState{}
	for name, src := range map[string]*fakeBucketSource{
		"source error": {err: stderrors.New("boom " + canarySecret)},
		"nil data":     {},
		"wrong bucket": {data: bad},
		"empty secret": {data: empty},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := recordingBucketForWorker(context.Background(), allowedInput(), src)
			require.Error(t, err)
			assert.Nil(t, got)
			for _, f := range []string{"%v", "%+v", "%s", "%#v"} {
				assert.NotContains(t, fmt.Sprintf(f, err), canarySecret)
				assert.NotContains(t, fmt.Sprintf(f, err), "sb_1")
			}
		})
	}
	t.Run("state turned unhealthy at read", func(t *testing.T) {
		got, err := recordingBucketForWorker(context.Background(), allowedInput(), &fakeBucketSource{data: unhealthy})
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("nil source", func(t *testing.T) {
		got, err := recordingBucketForWorker(context.Background(), allowedInput(), nil)
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestRecordingBucketGateInputHoldsNoSecret(t *testing.T) {
	in := allowedInput()
	for _, f := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(f, in), canarySecret)
	}
}
