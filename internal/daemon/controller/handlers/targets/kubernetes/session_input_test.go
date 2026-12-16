// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/hashicorp/boundary/internal/target/kubernetes"
	kubeStore "github.com/hashicorp/boundary/internal/target/kubernetes/store"
	"github.com/stretchr/testify/require"
)

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testTarget(ca, name string) *kubernetes.Target {
	tg := &kubernetes.Target{Target: &kubeStore.Target{}}
	tg.PublicId = "tk_1234567890"
	tg.SetStoredTLSTrust(ca, name)
	return tg
}

func TestBuildSessionInput(t *testing.T) {
	ctx := context.Background()
	ca := testCAPEM(t)
	const addr = "kube.example.com:6443"

	t.Run("valid target populates the input from stored trust only", func(t *testing.T) {
		msg, err := BuildSessionInput(ctx, testTarget(ca, "kube.example.com"), "s_1", "sc_1", addr)
		require.NoError(t, err)
		in := &services.KubernetesSessionInput{}
		require.NoError(t, msg.UnmarshalTo(in))
		require.Equal(t, "s_1", in.GetSessionId())
		require.Equal(t, "sc_1", in.GetConnectionId())
		require.Equal(t, "tk_1234567890", in.GetTargetId())
		require.Equal(t, addr, in.GetUpstreamAddress())
		require.Equal(t, ca, in.GetUpstreamCaPem())
		require.Equal(t, "kube.example.com", in.GetUpstreamServerName())
	})

	tests := []struct {
		name    string
		target  *kubernetes.Target
		sid     string
		cid     string
		addr    string
		wantMsg string
	}{
		{"nil target", nil, "s_1", "sc_1", addr, "no target"},
		{"no session id", testTarget(ca, "a.example"), "", "sc_1", addr, "no session id"},
		{"no connection id", testTarget(ca, "a.example"), "s_1", "", addr, "no connection id"},
		{"bad address", testTarget(ca, "a.example"), "s_1", "sc_1", "kube.example.com", "host:port"},
		{"zero port", testTarget(ca, "a.example"), "s_1", "sc_1", "kube.example.com:0", "host:port"},
		{"no CA", testTarget("", "a.example"), "s_1", "sc_1", addr, "no CA"},
		{"no server name", testTarget(ca, ""), "s_1", "sc_1", addr, "no TLS server name"},
		{"invalid stored CA", testTarget("not a pem", "a.example"), "s_1", "sc_1", addr, "trust material is invalid"},
		{"oversized id", testTarget(ca, "a.example"), strings.Repeat("s", 257), "sc_1", addr, "too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg, err := BuildSessionInput(ctx, tt.target, tt.sid, tt.cid, tt.addr)
			require.Error(t, err)
			require.Nil(t, msg)
			require.Contains(t, err.Error(), tt.wantMsg)
			require.NotContains(t, err.Error(), "BEGIN CERTIFICATE")
		})
	}
}
