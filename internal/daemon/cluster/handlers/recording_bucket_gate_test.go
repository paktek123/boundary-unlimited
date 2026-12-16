// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/stretchr/testify/assert"
)

func healthyBucketState() *plugin.StorageBucketCredentialState {
	return &plugin.StorageBucketCredentialState{
		State: &plugin.Permissions{
			Write: &plugin.Permission{State: plugin.StateType_STATE_TYPE_OK},
		},
	}
}

func okGateInput() RecordingBucketGateInput {
	return RecordingBucketGateInput{
		TargetRequiresRecording: true,
		SessionActive:           true,
		SessionWorkerId:         "w_1234567890",
		RequestingWorkerId:      "w_1234567890",
		BucketId:                "sb_1234567890",
		BucketState:             healthyBucketState(),
	}
}

func TestRecordingBucketCredentialAllowed(t *testing.T) {
	assert.True(t, RecordingBucketCredentialAllowed(okGateInput()))

	tests := map[string]func(*RecordingBucketGateInput){
		"target does not require recording": func(i *RecordingBucketGateInput) { i.TargetRequiresRecording = false },
		"session not active":                func(i *RecordingBucketGateInput) { i.SessionActive = false },
		"different worker":                  func(i *RecordingBucketGateInput) { i.RequestingWorkerId = "w_other" },
		"empty session worker": func(i *RecordingBucketGateInput) {
			i.SessionWorkerId, i.RequestingWorkerId = "", ""
		},
		"empty requesting worker": func(i *RecordingBucketGateInput) { i.RequestingWorkerId = "" },
		"no bucket id":            func(i *RecordingBucketGateInput) { i.BucketId = "" },
		"unknown bucket state":    func(i *RecordingBucketGateInput) { i.BucketState = nil },
		"empty bucket state": func(i *RecordingBucketGateInput) {
			i.BucketState = &plugin.StorageBucketCredentialState{}
		},
		"write permission errored": func(i *RecordingBucketGateInput) {
			i.BucketState.State.Write.State = plugin.StateType_STATE_TYPE_ERROR
		},
		"write permission unknown": func(i *RecordingBucketGateInput) {
			i.BucketState.State.Write.State = plugin.StateType_STATE_TYPE_UNKNOWN
		},
		"write permission unspecified": func(i *RecordingBucketGateInput) {
			i.BucketState.State.Write.State = plugin.StateType_STATE_TYPE_UNSPECIFIED
		},
		"no write permission reported": func(i *RecordingBucketGateInput) {
			i.BucketState.State.Write = nil
		},
	}
	for name, mod := range tests {
		t.Run("refuses: "+name, func(t *testing.T) {
			in := okGateInput()
			mod(&in)
			assert.False(t, RecordingBucketCredentialAllowed(in))
		})
	}
}
