// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package targets

import (
	"context"
	"errors"
	"testing"

	"github.com/paktek123/boundary-unlimited/globals"
	"github.com/paktek123/boundary-unlimited/internal/credential"
	"github.com/paktek123/boundary-unlimited/internal/target"
	"github.com/stretchr/testify/assert"
)

type gateTarget struct {
	target.Target
	typ       globals.Subtype
	recording bool
	keys      []string
	err       error
}

func (g *gateTarget) GetType() globals.Subtype        { return g.typ }
func (g *gateTarget) GetEnableSessionRecording() bool { return g.recording }
func (g *gateTarget) HostKeyPolicy(context.Context) ([]string, []string, error) {
	return g.keys, nil, g.err
}

// noPolicyTarget cannot report a policy at all.
type noPolicyTarget struct {
	target.Target
	recording bool
}

func (g *noPolicyTarget) GetType() globals.Subtype        { return sshSubtype }
func (g *noPolicyTarget) GetEnableSessionRecording() bool { return g.recording }

type gateSource struct {
	target.CredentialSource
	p credential.Purpose
}

func (g gateSource) CredentialPurpose() credential.Purpose { return g.p }

func TestRequireSshHostKeyPolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	injected := []target.CredentialSource{gateSource{p: credential.InjectedApplicationPurpose}}
	brokered := []target.CredentialSource{gateSource{p: credential.BrokeredPurpose}}
	canary := "ssh-ed25519 AAAAcanarykeybody"

	tests := []struct {
		name    string
		t       target.Target
		sources []target.CredentialSource
		wantErr bool
	}{
		{"injection on, policy populated", &gateTarget{typ: sshSubtype, keys: []string{canary}}, injected, false},
		{"recording on, policy populated", &gateTarget{typ: sshSubtype, recording: true, keys: []string{canary}}, nil, false},
		{"injection on, empty policy fails closed", &gateTarget{typ: sshSubtype}, injected, true},
		{"recording on, empty policy fails closed", &gateTarget{typ: sshSubtype, recording: true}, nil, true},
		{"injection on, invalid policy fails closed", &gateTarget{typ: sshSubtype, keys: []string{canary}, err: errors.New("bad")}, injected, true},
		{"unknown purpose treated as enabled", &gateTarget{typ: sshSubtype}, []target.CredentialSource{gateSource{p: "future"}}, true},
		{"cannot report policy, enabled fails closed", &noPolicyTarget{recording: true}, nil, true},
		{"features off unchanged", &gateTarget{typ: sshSubtype}, brokered, false},
		{"no sources, no recording unchanged", &gateTarget{typ: sshSubtype}, nil, false},
		{"non-ssh target unchanged", &gateTarget{typ: "tcp", recording: true}, injected, false},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := requireSshHostKeyPolicy(ctx, tt.t, tt.sources)
			if tt.wantErr {
				assert.Error(t, err)
				assert.NotContains(t, err.Error(), "canary")
				return
			}
			assert.NoError(t, err)
		})
	}
}
