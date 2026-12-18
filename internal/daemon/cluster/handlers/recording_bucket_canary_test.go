// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"testing"

	"github.com/hashicorp/boundary/sdk/pbs/controller/api/resources/targets"
	"github.com/paktek123/hadd/internal/gen/controller/api/services"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// walkMessageTypes calls fn for every message type reachable from md through
// message-typed fields, each type once.
func walkMessageTypes(md protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool, fn func(protoreflect.MessageDescriptor)) {
	if seen[md.FullName()] {
		return
	}
	seen[md.FullName()] = true
	fn(md)
	fields := md.Fields()
	for i := 0; i < fields.Len(); i++ {
		if m := fields.Get(i).Message(); m != nil {
			walkMessageTypes(m, seen, fn)
		}
	}
}

// TestClientFacingMessagesCarryNoRecordingBucket is the canary for #528: the
// secret recording bucket credential may travel only in the worker-facing
// LookupSessionResponse. It must not be reachable from the client-facing
// AuthorizeSession response or the session authorization data that is
// returned to a user (Refs #365).
func TestClientFacingMessagesCarryNoRecordingBucket(t *testing.T) {
	t.Parallel()
	bucketName := (&pbs.RecordingBucket{}).ProtoReflect().Descriptor().FullName()

	// Sanity check: the walker does find the bucket from the worker response.
	var found bool
	walkMessageTypes((&pbs.LookupSessionResponse{}).ProtoReflect().Descriptor(), map[protoreflect.FullName]bool{}, func(md protoreflect.MessageDescriptor) {
		if md.FullName() == bucketName {
			found = true
		}
	})
	require.True(t, found, "LookupSessionResponse must carry the recording bucket")

	for name, md := range map[string]protoreflect.MessageDescriptor{
		"AuthorizeSessionResponse": (&services.AuthorizeSessionResponse{}).ProtoReflect().Descriptor(),
		"SessionAuthorization":     (&targets.SessionAuthorization{}).ProtoReflect().Descriptor(),
		"SessionAuthorizationData": (&targets.SessionAuthorizationData{}).ProtoReflect().Descriptor(),
	} {
		name, md := name, md
		t.Run(name, func(t *testing.T) {
			walkMessageTypes(md, map[protoreflect.FullName]bool{}, func(m protoreflect.MessageDescriptor) {
				assert.NotEqual(t, bucketName, m.FullName(), "%s reaches the recording bucket", name)
				fields := m.Fields()
				for i := 0; i < fields.Len(); i++ {
					assert.NotEqual(t, "recording_bucket", string(fields.Get(i).Name()), "%s.%s", m.FullName(), fields.Get(i).Name())
				}
			})
		})
	}
}
