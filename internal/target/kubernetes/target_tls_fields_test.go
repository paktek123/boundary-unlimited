// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"testing"

	"github.com/hashicorp/boundary/internal/db"
	"github.com/hashicorp/boundary/internal/target/kubernetes/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTarget_VetForWriteTLSFields checks that the stored TLS trust fields are
// optional, but a value that is set is validated before it is written.
func TestTarget_VetForWriteTLSFields(t *testing.T) {
	ctx := context.Background()
	valid := testCertPEM(t)
	for _, tc := range []struct {
		name       string
		ca         string
		serverName string
		wantErr    bool
	}{
		{"both unset is valid", "", "", false},
		{"valid ca and server name", valid, "kube.example.test", false},
		{"ca that is not pem refused", "fake-ca-pem", "", true},
		{"server name with port refused", "", "kube.example.test:6443", true},
		{"ip literal server name refused", "", "10.0.0.5", true},
		{"server name with whitespace refused", "", "kube example.test", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tgt := &Target{Target: &store.Target{
				PublicId:      "tkube_____t1",
				ProjectId:     "p_1234567890",
				Name:          "kube",
				CaCertificate: tc.ca,
				TlsServerName: tc.serverName,
			}}
			err := tgt.VetForWrite(ctx, nil, db.UpdateOp)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}
