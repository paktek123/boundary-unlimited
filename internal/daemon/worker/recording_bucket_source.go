// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package worker

import (
	"context"
	"errors"
)

// ErrRecordingBucketUnavailable is returned when no storage bucket can be
// resolved for a session. It is a fixed class: it never carries bucket names,
// credentials or the text of the underlying error.
var ErrRecordingBucketUnavailable = errors.New("worker: recording bucket unavailable")

// ErrNoRecordingBucket is what a SessionBucketLookup returns when the session
// has no storage bucket.
var ErrNoRecordingBucket = errors.New("worker: session has no storage bucket")

// SessionBucketRef is the controller-provided description of the storage
// bucket for one session. Secret is held in memory only; the type redacts it
// from any formatting so it cannot reach logs or events by accident.
type SessionBucketRef struct {
	BucketId        string
	BucketName      string
	BucketPrefix    string
	StoragePluginId string
	Secret          []byte `json:"-"`
}

// String redacts the credential.
func (r SessionBucketRef) String() string { return "SessionBucketRef{redacted}" }

// MarshalJSON emits only a redaction marker so the credential cannot leak
// through structured logging or event payloads.
func (r SessionBucketRef) MarshalJSON() ([]byte, error) { return []byte(`"redacted"`), nil }

// GoString redacts the credential for %#v.
func (r SessionBucketRef) GoString() string { return r.String() }

// Release overwrites the credential bytes in place. The credential is
// per-session and memory-only, so it is released as soon as the opener has
// finished with it. The value receiver is deliberate: Secret shares its
// backing array with the caller's copy, and the lookup copies the secret out
// of the gRPC response, so zeroing it does not corrupt shared state.
func (r SessionBucketRef) Release() {
	for i := range r.Secret {
		r.Secret[i] = 0
	}
}

// SessionBucketLookup returns the bucket reference the controller supplied
// for the session. It returns ErrNoRecordingBucket when there is none.
type SessionBucketLookup func(ctx context.Context, sessionId string) (SessionBucketRef, error)

// SessionBucketOpener opens a connection to the bucket described by ref. The
// source overwrites ref.Secret as soon as the opener returns, so an opener
// must copy any credential bytes it needs to keep.
type SessionBucketOpener func(ctx context.Context, ref SessionBucketRef) (RecordingBucketSession, error)

// sessionBucketSource implements RecordingBucketSource over controller data.
// It fails closed: any missing piece yields ErrRecordingBucketUnavailable.
type sessionBucketSource struct {
	lookup SessionBucketLookup
	open   SessionBucketOpener
}

var _ RecordingBucketSource = (*sessionBucketSource)(nil)

// NewSessionBucketSource builds a RecordingBucketSource. Nil dependencies
// produce a source that refuses every session.
func NewSessionBucketSource(lookup SessionBucketLookup, open SessionBucketOpener) RecordingBucketSource {
	return &sessionBucketSource{lookup: lookup, open: open}
}

func (s *sessionBucketSource) Open(ctx context.Context, sessionId string) (RecordingBucketSession, error) {
	if s == nil || s.lookup == nil || s.open == nil || sessionId == "" {
		return nil, ErrRecordingBucketUnavailable
	}
	ref, err := s.lookup(ctx, sessionId)
	if err != nil || ref.BucketId == "" {
		return nil, ErrRecordingBucketUnavailable
	}
	bs, err := s.open(ctx, ref)
	ref.Release()
	if err != nil || isNilSession(bs) {
		if !isNilSession(bs) {
			_ = bs.Close()
		}
		return nil, ErrRecordingBucketUnavailable
	}
	return bs, nil
}
