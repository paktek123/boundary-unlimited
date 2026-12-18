// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package handlers

import (
	"context"

	"github.com/hashicorp/boundary/sdk/pbs/plugin"
	"github.com/paktek123/hadd/internal/errors"
	pbs "github.com/paktek123/hadd/internal/gen/controller/servers/services"
)

// RecordingBucketData is what a recordingBucketSource returns for a bucket.
type RecordingBucketData struct {
	// BucketId is the storage bucket id.
	BucketId string
	// Name, Prefix and PluginId are the non-secret descriptor fields.
	Name     string
	Prefix   string
	PluginId string
	// State is the bucket's current credential state, nil when unknown.
	State *plugin.StorageBucketCredentialState
	// Secret is the decrypted bucket credential.
	Secret []byte
}

// recordingBucketSource looks up a storage bucket's descriptor, credential
// state and decrypted secret. Tests use a fake; a repository-backed
// implementation follows in a later slice (Refs #365).
type recordingBucketSource interface {
	LookupRecordingBucket(ctx context.Context, bucketId string) (*RecordingBucketData, error)
}

// recordingBucketForWorker returns the session's recording bucket with its
// secret filled in, or nil. It consults the gate first and calls src only when
// the gate allows, so a refused session never causes a secret to be read. Any
// source error, missing data or bucket mismatch returns nil and an error whose
// text is fixed and never contains bucket or secret fields (fail closed).
//
// Nothing calls this yet: LookupSession does not populate the credential
// (enforcement-first, Refs #365). The secret must never reach
// AuthorizeSession or SessionAuthorizationData.
func recordingBucketForWorker(ctx context.Context, in RecordingBucketGateInput, src recordingBucketSource) (*pbs.RecordingBucket, error) {
	const op = "handlers.recordingBucketForWorker"
	if !RecordingBucketCredentialAllowed(in) {
		return nil, nil
	}
	if src == nil {
		return nil, errors.New(ctx, errors.InvalidParameter, op, "recording bucket source is not configured")
	}
	d, err := src.LookupRecordingBucket(ctx, in.BucketId)
	if err != nil {
		// The source error is deliberately not wrapped: it could carry
		// bucket or credential text.
		return nil, errors.New(ctx, errors.Internal, op, "recording bucket could not be read")
	}
	if d == nil || d.BucketId != in.BucketId || len(d.Secret) == 0 {
		return nil, errors.New(ctx, errors.Internal, op, "recording bucket is not usable")
	}
	// Re-check the state the source observed, not only the state the gate saw.
	in.BucketState = d.State
	if !RecordingBucketCredentialAllowed(in) {
		return nil, nil
	}
	secret := make([]byte, len(d.Secret))
	copy(secret, d.Secret)
	return &pbs.RecordingBucket{
		StorageBucketId: d.BucketId,
		Secret:          secret,
		BucketName:      d.Name,
		BucketPrefix:    d.Prefix,
		StoragePluginId: d.PluginId,
	}, nil
}
