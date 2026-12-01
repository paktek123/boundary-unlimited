// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"testing"

	services "github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

// validKubeInput uses a placeholder CA value; it is test data only.
func validKubeInput() *services.KubernetesSessionInput {
	return &services.KubernetesSessionInput{
		SessionId:          "s_test",
		ConnectionId:       "sc_test",
		TargetId:           "ttcp_test",
		UpstreamAddress:    "10.0.0.5:6443",
		UpstreamCaPem:      "fake-ca-pem",
		UpstreamServerName: "kube.example.test",
	}
}

func TestDecodeKubernetesSessionInput(t *testing.T) {
	ctx := context.Background()
	anyOf := func(m *services.KubernetesSessionInput) *anypb.Any {
		a, err := anypb.New(m)
		require.NoError(t, err)
		return a
	}
	t.Run("valid input decodes", func(t *testing.T) {
		got, err := decodeKubernetesSessionInput(ctx, nil, anyOf(validKubeInput()))
		require.NoError(t, err)
		assert.Equal(t, "sc_test", got.ConnectionId)
		assert.Equal(t, "10.0.0.5:6443", got.Address)
		assert.Equal(t, []byte("fake-ca-pem"), got.CAPEM)
		assert.Equal(t, "kube.example.test", got.ServerName)
	})
	cases := []struct {
		name   string
		mutate func(*services.KubernetesSessionInput)
	}{
		{"empty session id", func(m *services.KubernetesSessionInput) { m.SessionId = "" }},
		{"empty connection id", func(m *services.KubernetesSessionInput) { m.ConnectionId = "" }},
		{"empty target id", func(m *services.KubernetesSessionInput) { m.TargetId = "" }},
		{"empty CA bundle refused", func(m *services.KubernetesSessionInput) { m.UpstreamCaPem = "" }},
		{"empty server name", func(m *services.KubernetesSessionInput) { m.UpstreamServerName = "" }},
		{"address without port", func(m *services.KubernetesSessionInput) { m.UpstreamAddress = "10.0.0.5" }},
		{"address with empty host", func(m *services.KubernetesSessionInput) { m.UpstreamAddress = ":6443" }},
		{"address with empty port", func(m *services.KubernetesSessionInput) { m.UpstreamAddress = "10.0.0.5:" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validKubeInput()
			tc.mutate(in)
			_, err := decodeKubernetesSessionInput(ctx, nil, anyOf(in))
			assert.Error(t, err)
		})
	}
	t.Run("nil input refused", func(t *testing.T) {
		_, err := decodeKubernetesSessionInput(ctx, nil, nil)
		assert.Error(t, err)
	})
	t.Run("wrong message type refused", func(t *testing.T) {
		wrong, err := anypb.New(&services.KubernetesSessionInput{})
		require.NoError(t, err)
		wrong.TypeUrl = "type.googleapis.com/controller.servers.services.v1.SshSessionInput"
		_, err = decodeKubernetesSessionInput(ctx, nil, wrong)
		assert.Error(t, err)
	})
}
