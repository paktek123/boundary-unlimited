// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/boundary/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validSessionInputArgs() SessionInputArgs {
	return SessionInputArgs{
		SessionId:          "s_1234567890",
		ConnectionId:       "sc_1234567890",
		TargetId:           "tkube_1234567890",
		UpstreamAddress:    "kube.example.test:6443",
		UpstreamCAPEM:      "-----BEGIN CERTIFICATE-----\ntest-only\n-----END CERTIFICATE-----\n",
		UpstreamServerName: "kube.example.test",
	}
}

func TestBuildSessionInput_Valid(t *testing.T) {
	ctx := context.Background()
	a := validSessionInputArgs()
	msg, err := BuildSessionInput(ctx, a)
	require.NoError(t, err)
	in := &services.KubernetesSessionInput{}
	require.NoError(t, msg.UnmarshalTo(in))
	assert.Equal(t, a.SessionId, in.GetSessionId())
	assert.Equal(t, a.ConnectionId, in.GetConnectionId())
	assert.Equal(t, a.TargetId, in.GetTargetId())
	assert.Equal(t, a.UpstreamAddress, in.GetUpstreamAddress())
	assert.Equal(t, a.UpstreamCAPEM, in.GetUpstreamCaPem())
	assert.Equal(t, a.UpstreamServerName, in.GetUpstreamServerName())
}

func TestBuildSessionInput_FailsClosed(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		mutate func(*SessionInputArgs)
	}{
		{"no session id", func(a *SessionInputArgs) { a.SessionId = "" }},
		{"no connection id", func(a *SessionInputArgs) { a.ConnectionId = "" }},
		{"no target id", func(a *SessionInputArgs) { a.TargetId = "" }},
		{"no ca bundle", func(a *SessionInputArgs) { a.UpstreamCAPEM = "" }},
		{"oversized ca bundle", func(a *SessionInputArgs) { a.UpstreamCAPEM = strings.Repeat("a", maxSessionInputCAPEMLength+1) }},
		{"no server name", func(a *SessionInputArgs) { a.UpstreamServerName = "" }},
		{"address without port", func(a *SessionInputArgs) { a.UpstreamAddress = "kube.example.test" }},
		{"address port zero", func(a *SessionInputArgs) { a.UpstreamAddress = "kube.example.test:0" }},
		{"address with empty host", func(a *SessionInputArgs) { a.UpstreamAddress = ":6443" }},
		{"oversized field", func(a *SessionInputArgs) { a.TargetId = strings.Repeat("t", maxSessionInputFieldLength+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := validSessionInputArgs()
			tc.mutate(&a)
			msg, err := BuildSessionInput(ctx, a)
			require.Error(t, err)
			assert.Nil(t, msg)
			// The error text must not echo the CA bundle.
			assert.NotContains(t, err.Error(), "BEGIN CERTIFICATE")
		})
	}
}

// TestBuildSessionInput_NoCredentialField checks that the message type has no
// field that could carry a brokered credential.
func TestBuildSessionInput_NoCredentialField(t *testing.T) {
	msg, err := BuildSessionInput(context.Background(), validSessionInputArgs())
	require.NoError(t, err)
	in := &services.KubernetesSessionInput{}
	require.NoError(t, msg.UnmarshalTo(in))
	fields := in.ProtoReflect().Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		name := string(fields.Get(i).Name())
		assert.NotContains(t, name, "credential")
		assert.NotContains(t, name, "token")
		assert.NotContains(t, name, "password")
	}
}
