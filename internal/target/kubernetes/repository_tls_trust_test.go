// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes_test

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/internal/db"
	"github.com/hashicorp/boundary/internal/iam"
	"github.com/hashicorp/boundary/internal/kms"
	"github.com/hashicorp/boundary/internal/target"
	"github.com/hashicorp/boundary/internal/target/kubernetes"
	"github.com/stretchr/testify/require"
)

// TestRepository_LookupTarget_TLSTrust checks that stored trust material is
// read back through the repository lookup (the target_all_subtypes view).
func TestRepository_LookupTarget_TLSTrust(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	conn, _ := db.TestSetup(t, "postgres")
	rw := db.New(conn)
	wrapper := db.TestWrapper(t)
	testKms := kms.TestKms(t, conn, wrapper)
	_, proj := iam.TestScopes(t, iam.TestRepo(t, conn, wrapper))
	repo, err := target.NewRepository(ctx, rw, rw, testKms)
	require.NoError(t, err)

	tar := kubernetes.TestTarget(ctx, t, conn, proj.GetPublicId(), "tls-trust")

	// Unset trust reads back empty and valid.
	got, err := repo.LookupTarget(ctx, tar.GetPublicId())
	require.NoError(t, err)
	kt, ok := got.(*kubernetes.Target)
	require.True(t, ok)
	require.Empty(t, kt.CaCertificate)
	require.Empty(t, kt.TlsServerName)

	// Stored values (public placeholders, not real certificates) read back as
	// stored. The domain getter, not the lookup, validates them.
	_, err = rw.Exec(ctx, "update target_kubernetes set ca_certificate = ?, tls_server_name = ? where public_id = ?",
		[]any{"PEM-PLACEHOLDER", "kube.example.test", tar.GetPublicId()})
	require.NoError(t, err)
	got, err = repo.LookupTarget(ctx, tar.GetPublicId())
	require.NoError(t, err)
	kt, ok = got.(*kubernetes.Target)
	require.True(t, ok)
	require.Equal(t, "PEM-PLACEHOLDER", kt.CaCertificate)
	require.Equal(t, "kube.example.test", kt.TlsServerName)
	_, _, err = kt.TLSTrust(ctx)
	require.Error(t, err, "a malformed stored CA is refused on read")
}
