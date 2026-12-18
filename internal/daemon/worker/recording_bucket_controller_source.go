// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package worker

// NewControllerBucketSource composes the controller-backed recording bucket
// source: the session client reads LookupSession on behalf of workerId, the
// lookup copies the bucket descriptor and secret into a redacting
// SessionBucketRef, and the opener opens the bucket. The secret is released as
// soon as the opener returns and nothing is cached across sessions.
//
// It fails closed: a nil client, empty worker id or nil opener produce a
// source that refuses every session with ErrRecordingBucketUnavailable.
// Nothing installs it yet: the ssh recording factory stays uninstalled until
// the finalizer and spec provider exist (Refs #455, #363), so recording
// behaviour does not change.
func NewControllerBucketSource(client sessionLookupClient, workerId string, open SessionBucketOpener) RecordingBucketSource {
	return NewSessionBucketSource(
		NewLookupSessionBucketLookup(NewSessionLookupFunc(client, workerId)),
		open,
	)
}
