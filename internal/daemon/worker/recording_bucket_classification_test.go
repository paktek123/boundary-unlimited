// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"reflect"
	"testing"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
	"github.com/stretchr/testify/require"
)

// TestRecordingBucketFieldClassification pins the event redaction class of the
// recording bucket fields: the credential and the message that carries it are
// secret (so the event filter redacts them) and the descriptor is public. A
// change here must be a conscious one (Refs #454).
func TestRecordingBucketFieldClassification(t *testing.T) {
	classOf := func(typ reflect.Type, field string) string {
		f, ok := typ.FieldByName(field)
		require.True(t, ok, "%s.%s must exist", typ.Name(), field)
		return f.Tag.Get("class")
	}
	rb := reflect.TypeOf(services.RecordingBucket{})
	require.Equal(t, "secret", classOf(rb, "Secret"))
	for _, f := range []string{"StorageBucketId", "BucketName", "BucketPrefix", "StoragePluginId"} {
		require.Equal(t, "public", classOf(rb, f), f)
	}
	resp := reflect.TypeOf(services.LookupSessionResponse{})
	require.Equal(t, "secret", classOf(resp, "RecordingBucket"))
	require.Equal(t, "secret", classOf(resp, "TofuToken"))
}
