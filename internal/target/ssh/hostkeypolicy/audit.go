// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	"context"

	"github.com/hashicorp/boundary/internal/errors"
	"github.com/hashicorp/boundary/internal/event"
	"google.golang.org/protobuf/types/known/structpb"
)

// EmitChange writes one audit event for a host key policy change. The event
// carries the target id and the SHA-256 fingerprints of the previous and new
// policy only (see Change); the actor comes from the request info on ctx. A
// nil change (an update that did not change the policy) writes nothing. A
// write failure is returned so the caller can refuse the change instead of
// letting a trust anchor change go unaudited.
//
// Nothing calls it yet: the API handler that accepts the policy is slice (b) of
// #364 (#445), so no event is emitted today.
func EmitChange(ctx context.Context, c *Change) error {
	const op = "hostkeypolicy.EmitChange"
	if c == nil {
		return nil
	}
	if c.TargetID == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "missing target id")
	}
	details, err := structpb.NewStruct(map[string]any{
		"target_id":                      c.TargetID,
		"previous_host_key_fingerprints": toAnySlice(c.PreviousKeys),
		"new_host_key_fingerprints":      toAnySlice(c.NewKeys),
		"previous_host_ca_fingerprints":  toAnySlice(c.PreviousCAs),
		"new_host_ca_fingerprints":       toAnySlice(c.NewCAs),
	})
	if err != nil {
		return errors.Wrap(ctx, err, op)
	}
	// WithFlush makes the write synchronous so a failure is returned and the
	// caller can refuse an unaudited change.
	if err := event.WriteAudit(ctx, op, event.WithFlush(), event.WithRequest(&event.Request{
		Operation: "ssh-host-key-policy-change",
		Details:   details,
	})); err != nil {
		return errors.Wrap(ctx, err, op)
	}
	return nil
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}
