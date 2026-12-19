// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	stderrors "errors"
	"math/big"
	"testing"
	"time"

	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	kubeStore "github.com/paktek123/hadd/internal/target/kubernetes/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeKubeLookup struct {
	info  KubernetesTargetInfo
	found bool
	err   error
	got   string
}

func (f *fakeKubeLookup) LookupKubernetesTarget(_ context.Context, sid string) (KubernetesTargetInfo, bool, error) {
	f.got = sid
	return f.info, f.found, f.err
}

func fakeKubeCA(t *testing.T) string {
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

func fakeKubeTarget(ca, name string) *kubernetes.Target {
	tg := &kubernetes.Target{Target: &kubeStore.Target{}}
	tg.PublicId = "tk_1234567890"
	tg.SetStoredTLSTrust(ca, name)
	return tg
}

func TestNewKubernetesProtocolContext(t *testing.T) {
	req := &pbs.AuthorizeConnectionRequest{SessionId: "s_1234567890"}
	ca := fakeKubeCA(t)
	call := func(l KubernetesTargetLookup, r *pbs.AuthorizeConnectionRequest) (*pbs.KubernetesSessionInput, error) {
		pc, err := NewKubernetesProtocolContext(l)(context.Background(), nil, nil, nil, r, nil, "sc_1234567890", nil)
		if err != nil || pc == nil {
			return nil, err
		}
		in := &pbs.KubernetesSessionInput{}
		require.NoError(t, pc.UnmarshalTo(in))
		return in, nil
	}

	t.Run("stored trust is encoded with the connection just created", func(t *testing.T) {
		l := &fakeKubeLookup{found: true, info: KubernetesTargetInfo{Target: fakeKubeTarget(ca, "kube.example.com"), UpstreamAddress: "kube.example.com:6443"}}
		in, err := call(l, req)
		require.NoError(t, err)
		require.NotNil(t, in)
		assert.Equal(t, "s_1234567890", l.got)
		assert.Equal(t, "sc_1234567890", in.GetConnectionId())
		assert.Equal(t, ca, in.GetUpstreamCaPem())
		assert.Equal(t, "kube.example.com", in.GetUpstreamServerName())
		assert.Equal(t, "kube.example.com:6443", in.GetUpstreamAddress())
	})
	t.Run("not a kubernetes target leaves the response unchanged", func(t *testing.T) {
		in, err := call(&fakeKubeLookup{found: false}, req)
		require.NoError(t, err)
		assert.Nil(t, in)
	})
	refused := map[string]struct {
		l KubernetesTargetLookup
		r *pbs.AuthorizeConnectionRequest
	}{
		"nil lookup":      {nil, req},
		"nil request":     {&fakeKubeLookup{}, nil},
		"empty session":   {&fakeKubeLookup{}, &pbs.AuthorizeConnectionRequest{}},
		"lookup error":    {&fakeKubeLookup{err: stderrors.New("db down tk_1234567890")}, req},
		"nil target":      {&fakeKubeLookup{found: true, info: KubernetesTargetInfo{UpstreamAddress: "k:6443"}}, req},
		"no stored CA":    {&fakeKubeLookup{found: true, info: KubernetesTargetInfo{Target: fakeKubeTarget("", "k"), UpstreamAddress: "k:6443"}}, req},
		"no server name":  {&fakeKubeLookup{found: true, info: KubernetesTargetInfo{Target: fakeKubeTarget(ca, ""), UpstreamAddress: "k:6443"}}, req},
		"bad address":     {&fakeKubeLookup{found: true, info: KubernetesTargetInfo{Target: fakeKubeTarget(ca, "k"), UpstreamAddress: "k"}}, req},
		"garbage CA text": {&fakeKubeLookup{found: true, info: KubernetesTargetInfo{Target: fakeKubeTarget("not a cert", "k"), UpstreamAddress: "k:6443"}}, req},
	}
	for name, tc := range refused {
		t.Run("refuses: "+name, func(t *testing.T) {
			in, err := call(tc.l, tc.r)
			require.Error(t, err)
			assert.Nil(t, in)
			assert.NotContains(t, err.Error(), "tk_1234567890")
			assert.NotContains(t, err.Error(), "db down")
			assert.NotContains(t, err.Error(), "not a cert")
		})
	}
}
