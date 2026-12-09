// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionBucketRefRelease(t *testing.T) {
	secret := []byte("fake-secret-bytes")
	ref := SessionBucketRef{BucketId: "sb_1", Secret: secret}
	ref.Release()
	assert.Equal(t, make([]byte, len("fake-secret-bytes")), secret)
	// Releasing an empty ref must not panic.
	SessionBucketRef{}.Release()
}

func TestSessionBucketSourceReleasesSecretAfterOpen(t *testing.T) {
	for name, openErr := range map[string]error{"open succeeds": nil, "open fails": errors.New("boom")} {
		t.Run(name, func(t *testing.T) {
			secret := []byte("fake-secret-bytes")
			lookup := func(context.Context, string) (SessionBucketRef, error) {
				return SessionBucketRef{BucketId: "sb_1", Secret: secret}, nil
			}
			var seenDuringOpen string
			open := func(_ context.Context, ref SessionBucketRef) (RecordingBucketSession, error) {
				seenDuringOpen = string(ref.Secret)
				if openErr != nil {
					return nil, openErr
				}
				return &fakeBucketSession{}, nil
			}
			_, err := NewSessionBucketSource(lookup, open).Open(context.Background(), "s_1")
			if openErr != nil {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, "fake-secret-bytes", seenDuringOpen, "the opener sees the credential")
			assert.Equal(t, make([]byte, len(secret)), secret, "the credential is overwritten once the opener returns")
		})
	}
}
