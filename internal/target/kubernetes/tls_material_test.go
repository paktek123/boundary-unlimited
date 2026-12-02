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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertPEM generates a throwaway self-signed CA certificate at test time.
func testCertPEM(t *testing.T) string {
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

func TestValidateCACertificate(t *testing.T) {
	ctx := context.Background()
	one := testCertPEM(t)
	two := testCertPEM(t)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("test-only")}))
	tests := []struct {
		name    string
		ca      string
		wantErr bool
	}{
		{"one certificate", one, false},
		{"bundle of two certificates", one + two, false},
		{"empty", "", true},
		{"not pem", "fake-ca-pem", true},
		{"private key block refused", keyPEM, true},
		{"certificate and private key refused", one + keyPEM, true},
		{"certificate block that does not parse", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not der")})), true},
		{"trailing non pem data refused", one + "junk", true},
		{"oversized bundle refused", strings.Repeat("A", maxCACertificateBytes+1), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCACertificate(ctx, tt.ca)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestValidateTLSServerName(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"simple dns name", "kube.example.test", false},
		{"single label", "kube", false},
		{"hyphen inside label", "my-kube.example.test", false},
		{"empty", "", true},
		{"wildcard refused", "*.example.test", true},
		{"scheme refused", "https://kube.example.test", true},
		{"port refused", "kube.example.test:6443", true},
		{"whitespace refused", "kube example.test", true},
		{"ip literal has colon refused", "10.0.0.5:6443", true},
		{"ipv4 literal refused", "10.0.0.5", true},
		{"ipv6 literal refused", "::1", true},
		{"empty label refused", "kube..example.test", true},
		{"leading hyphen refused", "-kube.example.test", true},
		{"trailing hyphen label refused", "kube-.example.test", true},
		{"label longer than 63 refused", strings.Repeat("a", 64) + ".example.test", true},
		{"name longer than 253 refused", strings.Repeat("a.", 127) + "com", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTLSServerName(ctx, tt.in)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}
