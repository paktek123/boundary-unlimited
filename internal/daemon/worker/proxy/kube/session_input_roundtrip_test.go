// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"testing"

	kubehandler "github.com/hashicorp/boundary/internal/daemon/controller/handlers/targets/kubernetes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSessionInput_RoundTripFromController builds the KubernetesSessionInput
// with the controller builder, then decodes the same wire value with the
// worker decoder. It proves the two sides agree on field names and bounds.
func TestSessionInput_RoundTripFromController(t *testing.T) {
	ctx := context.Background()
	caPEM := otherCA(t)
	wire, err := kubehandler.BuildSessionInput(ctx, kubehandler.SessionInputArgs{
		SessionId:          "s_roundtrip1",
		ConnectionId:       "sc_roundtrip1",
		TargetId:           "ttcp_roundtrip1",
		UpstreamAddress:    "10.0.0.1:6443",
		UpstreamCAPEM:      string(caPEM),
		UpstreamServerName: "kube.example.test",
	})
	require.NoError(t, err)

	cfg, err := decodeKubernetesSessionInput(ctx, nil, wire)
	require.NoError(t, err)
	assert.Equal(t, "sc_roundtrip1", cfg.ConnectionId)
	assert.Equal(t, "10.0.0.1:6443", cfg.Config.Address)
	assert.Equal(t, "kube.example.test", cfg.Config.ServerName)
	assert.Equal(t, caPEM, cfg.Config.CAPEM)
}
