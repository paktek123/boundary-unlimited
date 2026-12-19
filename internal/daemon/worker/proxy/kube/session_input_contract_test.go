// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"testing"

	kubehandler "github.com/paktek123/hadd/internal/daemon/controller/handlers/targets/kubernetes"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	kubeStore "github.com/paktek123/hadd/internal/target/kubernetes/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// contractTarget is a kubernetes target whose stored trust material is a CA
// generated at test time.
func contractTarget(ca, name string) *kubernetes.Target {
	tg := &kubernetes.Target{Target: &kubeStore.Target{}}
	tg.PublicId = "tk_1234567890"
	tg.SetStoredTLSTrust(ca, name)
	return tg
}

// TestControllerInputIsAcceptedByWorkerDecoder pins the contract between the
// controller builder (kubehandler.BuildSessionInput) and the worker decoder:
// whatever the builder produces for a valid target decodes and is accepted by
// kube.New, with the stored CA and server name unchanged; whatever the builder
// refuses never reaches the decoder.
func TestControllerInputIsAcceptedByWorkerDecoder(t *testing.T) {
	ctx := context.Background()
	ca := testCAPEM(t)

	t.Run("valid target round trips", func(t *testing.T) {
		pb, err := kubehandler.BuildSessionInput(ctx, contractTarget(ca, "kube.example.test"), "s_1234567890", "sc_1234567890", "10.0.0.5:6443")
		require.NoError(t, err)
		got, err := decodeKubernetesSessionInput(ctx, nil, pb)
		require.NoError(t, err)
		assert.Equal(t, "sc_1234567890", got.ConnectionId)
		assert.Equal(t, "10.0.0.5:6443", got.Address)
		assert.Equal(t, []byte(ca), got.CAPEM)
		assert.Equal(t, "kube.example.test", got.ServerName)
		_, err = New(ctx, got.Config)
		assert.NoError(t, err)
	})
	t.Run("builder refusals produce nothing for the decoder", func(t *testing.T) {
		for name, tg := range map[string]*kubernetes.Target{
			"no CA":          contractTarget("", "kube.example.test"),
			"no server name": contractTarget(ca, ""),
		} {
			pb, err := kubehandler.BuildSessionInput(ctx, tg, "s_1234567890", "sc_1234567890", "10.0.0.5:6443")
			require.Error(t, err, name)
			assert.Nil(t, pb, name)
			// The builder returns a nil proto on refusal, so this pins the
			// decoder's nil-safety (it must refuse, not panic), not the contract.
			_, err = decodeKubernetesSessionInput(ctx, nil, pb)
			assert.Error(t, err, name)
		}
	})
}
