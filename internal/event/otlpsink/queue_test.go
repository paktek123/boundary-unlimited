// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package otlpsink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/event"
	"github.com/paktek123/boundary-unlimited/internal/event/sinkqueue"
	"github.com/stretchr/testify/require"
)

// instantClock makes every backoff wait return at once.
type instantClock struct{}

func (instantClock) After(time.Duration) <-chan time.Time {
	c := make(chan time.Time, 1)
	c <- time.Time{}
	return c
}

const queueEntry = `{"id":"1","type":"audit","time":"2026-12-07T10:00:00Z"}`

func queueConfig(s sinkqueue.Sender, maxEntries int) sinkqueue.Config {
	return sinkqueue.Config{
		Sender: s, MaxEntries: maxEntries, MaxBytes: 1 << 20, BatchSize: 1,
		FlushInterval: time.Minute, MaxAttempts: 3,
		BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
		Guarantee: event.BestEffort, Clock: instantClock{},
		Jitter: func() float64 { return 0 },
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		require.True(t, time.Now().Before(deadline), "condition not reached")
		time.Sleep(time.Millisecond)
	}
}

func closeBatcher(t *testing.T, b *sinkqueue.Batcher) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = b.Close(ctx)
}

// A collector answering 503 twice and then 200 gets the same batch three
// times through the real queue, and the entry is counted as sent.
func TestQueue_5xxIsRetriedThenDelivered(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)

	b, err := sinkqueue.New(queueConfig(s, 10))
	require.NoError(t, err)
	t.Cleanup(func() { closeBatcher(t, b) })
	require.NoError(t, b.Enqueue([]byte(queueEntry)))

	waitFor(t, func() bool { return b.Sent() == 1 })
	require.EqualValues(t, 3, calls.Load())
	require.EqualValues(t, 0, b.Dropped())
}

// A collector answering 400 is asked once, and the entry is dropped and counted.
func TestQueue_4xxIsDroppedWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)

	b, err := sinkqueue.New(queueConfig(s, 10))
	require.NoError(t, err)
	t.Cleanup(func() { closeBatcher(t, b) })
	require.NoError(t, b.Enqueue([]byte(queueEntry)))

	waitFor(t, func() bool { return b.Dropped() == 1 })
	require.EqualValues(t, 1, calls.Load(), "a permanent 4xx must not be retried")
	require.EqualValues(t, 0, b.Sent())
}

// With the collector hung, Enqueue still returns at once, never errors in
// best-effort mode, and the overflow is counted as dropped.
func TestQueue_FullQueueNeverBlocksEnqueue(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	s, err := New(trustedConfig(srv))
	require.NoError(t, err)

	b, err := sinkqueue.New(queueConfig(s, 2))
	require.NoError(t, err)
	t.Cleanup(func() { closeBatcher(t, b) })

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			if err := b.Enqueue([]byte(queueEntry)); err != nil {
				t.Errorf("enqueue %d: %v", i, err)
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Enqueue blocked on a hung collector")
	}
	require.NotZero(t, b.Dropped(), "overflow must be counted")
}
