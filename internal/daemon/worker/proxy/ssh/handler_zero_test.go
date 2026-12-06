// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"testing"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy/ssh/injectauth"
)

func TestZeroInjectedCredential_ClearsKeyAndPassphrase(t *testing.T) {
	cases := []struct {
		name       string
		privateKey []byte
		passphrase []byte
	}{
		{name: "key only", privateKey: []byte("fake-key-bytes"), passphrase: nil},
		{name: "key and passphrase", privateKey: []byte("fake-key-bytes"), passphrase: []byte("fake-pass")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Keep references to the original backing arrays, which is what the
			// caller and the working copy share.
			key := tc.privateKey
			pass := tc.passphrase
			in := injectauth.Input{PrivateKey: key, Passphrase: pass}
			zeroInjectedCredential(&in)
			for i, b := range key {
				if b != 0 {
					t.Fatalf("private key byte %d not cleared", i)
				}
			}
			for i, b := range pass {
				if b != 0 {
					t.Fatalf("passphrase byte %d not cleared", i)
				}
			}
		})
	}
}
