// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes_test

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

	"github.com/paktek123/hadd/internal/db"
	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/iam"
	"github.com/paktek123/hadd/internal/kms"
	"github.com/paktek123/hadd/internal/target"
	"github.com/paktek123/hadd/internal/target/kubernetes"
	"github.com/paktek123/hadd/internal/target/kubernetes/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// throwawayCAPEM returns a CA certificate generated for this test only.
func throwawayCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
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

// TestRepository_CreateTarget_TLSTrust checks that validated trust material is
// stored by CreateTarget and that unvalidated material is refused on write.
func TestRepository_CreateTarget_TLSTrust(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	repo, err := target.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)

	newTarget := func(name string) *kubernetes.Target {
		tar, err := target.New(ctx, kubernetes.Subtype, proj.PublicId,
			target.WithName(name), target.WithDefaultPort(443))
		require.NoError(t, err)
		return tar.(*kubernetes.Target)
	}
	readRow := func(id string) *kubernetes.Target {
		row := &kubernetes.Target{Target: &store.Target{PublicId: id}}
		require.NoError(t, rw.LookupById(ctx, row))
		return row
	}

	t.Run("valid trust is stored and read back", func(t *testing.T) {
		ca := throwawayCAPEM(t)
		tar := newTarget("trust-valid")
		require.NoError(t, tar.SetTLSTrust(ctx, ca, "kube.example.test"))
		created, err := repo.CreateTarget(ctx, tar)
		require.NoError(t, err)
		row := readRow(created.GetPublicId())
		gotCA, gotName, err := row.TLSTrust(ctx)
		require.NoError(t, err)
		assert.Equal(t, ca, gotCA)
		assert.Equal(t, "kube.example.test", gotName)
	})
	t.Run("unset trust stays unset", func(t *testing.T) {
		created, err := repo.CreateTarget(ctx, newTarget("trust-unset"))
		require.NoError(t, err)
		gotCA, gotName, err := readRow(created.GetPublicId()).TLSTrust(ctx)
		require.NoError(t, err)
		assert.Empty(t, gotCA)
		assert.Empty(t, gotName)
	})
	t.Run("ca only and server name only are stored independently", func(t *testing.T) {
		ca := throwawayCAPEM(t)
		caOnly := newTarget("trust-ca-only")
		require.NoError(t, caOnly.SetTLSTrust(ctx, ca, ""))
		created, err := repo.CreateTarget(ctx, caOnly)
		require.NoError(t, err)
		gotCA, gotName, err := readRow(created.GetPublicId()).TLSTrust(ctx)
		require.NoError(t, err)
		assert.Equal(t, ca, gotCA)
		assert.Empty(t, gotName)

		nameOnly := newTarget("trust-name-only")
		require.NoError(t, nameOnly.SetTLSTrust(ctx, "", "kube.example.test"))
		created, err = repo.CreateTarget(ctx, nameOnly)
		require.NoError(t, err)
		gotCA, gotName, err = readRow(created.GetPublicId()).TLSTrust(ctx)
		require.NoError(t, err)
		assert.Empty(t, gotCA)
		assert.Equal(t, "kube.example.test", gotName)
	})
	t.Run("unvalidated trust is refused on write", func(t *testing.T) {
		tar := newTarget("trust-invalid")
		tar.SetStoredTLSTrust("not a certificate", "kube.example.test")
		_, err := repo.CreateTarget(ctx, tar)
		require.Error(t, err)
		assert.True(t, errors.Match(errors.T(errors.InvalidParameter), err), "unexpected error code: %v", err)
		assert.NotContains(t, err.Error(), "not a certificate")
	})
}
