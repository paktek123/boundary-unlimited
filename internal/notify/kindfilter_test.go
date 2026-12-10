// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func kindEvent(k Kind) Event {
	return Event{Type: "access_request." + string(k), RequestID: "arq_1234567890", ScopeID: "global", Timestamp: time.Unix(1700000000, 0).UTC(), Summary: summaries[k]}
}

func TestKindFilter(t *testing.T) {
	all := []Kind{KindRequested, KindApproved, KindDenied, KindExpired, KindCancelled}
	tests := []struct {
		name    string
		allowed []Kind
		want    []Kind
	}{
		{"no allow-list delivers all", nil, all},
		{"only requested", []Kind{KindRequested}, []Kind{KindRequested}},
		{"outcomes", []Kind{KindApproved, KindDenied}, []Kind{KindApproved, KindDenied}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &RecorderNotifier{}
			n, err := NewKindFilter(rec, tt.allowed...)
			require.NoError(t, err)
			for _, k := range all {
				require.NoError(t, n.Notify(context.Background(), kindEvent(k)))
			}
			var got []Kind
			for _, e := range rec.Events() {
				got = append(got, Kind(e.Type[len("access_request."):]))
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestKindFilter_Invalid(t *testing.T) {
	rec := &RecorderNotifier{}
	for name, kinds := range map[string][]Kind{
		"unknown":   {Kind("https://secret.example/x")},
		"duplicate": {KindDenied, KindDenied},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := NewKindFilter(rec, kinds...)
			require.Nil(t, n)
			require.ErrorIs(t, err, ErrInvalidKindFilter)
			require.NotContains(t, err.Error(), "secret.example")
		})
	}
	_, err := NewKindFilter(nil, KindDenied)
	require.ErrorIs(t, err, ErrInvalidKindFilter)
}

func TestKindFilter_FailureIsolationAndNoEventForFiltered(t *testing.T) {
	failing := &RecorderNotifier{Err: errors.New("boom https://secret.example")}
	fa, err := NewKindFilter(failing, KindRequested)
	require.NoError(t, err)
	ok := &RecorderNotifier{}
	fo, err := NewKindFilter(ok, KindApproved)
	require.NoError(t, err)
	f, err := NewFanOut(time.Second, fa, fo)
	require.NoError(t, err)

	// approved: filtered-out failing destination does not fail, other receives.
	require.NoError(t, f.Notify(context.Background(), kindEvent(KindApproved)))
	require.Len(t, ok.Events(), 1)

	// requested: failing destination fails, error is fixed text, other gets nothing.
	err = f.Notify(context.Background(), kindEvent(KindRequested))
	require.ErrorIs(t, err, ErrNotifierFailed)
	require.NotContains(t, err.Error(), "secret.example")
	require.Len(t, ok.Events(), 1)
}
