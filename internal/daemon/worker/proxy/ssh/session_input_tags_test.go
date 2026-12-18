// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"reflect"
	"testing"

	"github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// TestSshInjectedCredentialSecretTags guards against a regeneration silently
// dropping the redaction class from the injected credential fields.
func TestSshInjectedCredentialSecretTags(t *testing.T) {
	typ := reflect.TypeOf(services.SshInjectedCredential{})
	for _, name := range []string{"Username", "Password", "PrivateKey", "Passphrase"} {
		f, ok := typ.FieldByName(name)
		if !ok {
			t.Fatalf("field %s missing", name)
		}
		if got := f.Tag.Get("class"); got != "secret" {
			t.Errorf("%s: class tag = %q, want secret", name, got)
		}
	}
	f, ok := reflect.TypeOf(services.SshSessionInput{}).FieldByName("InjectedCredential")
	if !ok || f.Tag.Get("class") != "secret" {
		t.Errorf("SshSessionInput.InjectedCredential must carry class:secret")
	}
}
