// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kube

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

// testCAPEM generates a throwaway self-signed CA at test time.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kube-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// validKubeInput uses a CA generated at test time; it is test data only.
func validKubeInput(t *testing.T) *services.KubernetesSessionInput {
	return &services.KubernetesSessionInput{
		SessionId:          "s_test",
		ConnectionId:       "sc_test",
		TargetId:           "ttcp_test",
		UpstreamAddress:    "10.0.0.5:6443",
		UpstreamCaPem:      testCAPEM(t),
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
		in := validKubeInput(t)
		got, err := decodeKubernetesSessionInput(ctx, nil, anyOf(in))
		require.NoError(t, err)
		assert.Equal(t, "sc_test", got.ConnectionId)
		assert.Equal(t, "10.0.0.5:6443", got.Address)
		assert.Equal(t, []byte(in.GetUpstreamCaPem()), got.CAPEM)
		assert.Equal(t, "kube.example.test", got.ServerName)
		// The decoded config must be accepted by kube.New.
		_, err = New(ctx, got.Config)
		assert.NoError(t, err)
	})
	t.Run("CA that is not PEM is refused by kube.New", func(t *testing.T) {
		in := validKubeInput(t)
		in.UpstreamCaPem = "fake-ca-pem"
		got, err := decodeKubernetesSessionInput(ctx, nil, anyOf(in))
		require.NoError(t, err)
		_, err = New(ctx, got.Config)
		assert.Error(t, err)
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
			in := validKubeInput(t)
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
