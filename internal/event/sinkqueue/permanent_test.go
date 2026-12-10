// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sinkqueue

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/event"
	"github.com/stretchr/testify/require"
)

// countingSender counts Send calls and always returns err.
type countingSender struct {
	calls atomic.Int32
	err   error
}

func (s *countingSender) Send(context.Context, [][]byte) error {
	s.calls.Add(1)
	return s.err
}

func waitDropped(t *testing.T, b *Batcher, want uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for b.Dropped() != want {
		require.True(t, time.Now().Before(deadline), "dropped=%d want %d", b.Dropped(), want)
		time.Sleep(time.Millisecond)
	}
}

func TestPermanentErrorIsNotRetried(t *testing.T) {
	s := &countingSender{err: fmt.Errorf("rejected: %w", ErrPermanent)}
	b, err := New(cfg(s, &fakeClock{}, event.BestEffort))
	require.NoError(t, err)
	require.NoError(t, b.Enqueue([]byte("a")))
	require.NoError(t, b.Enqueue([]byte("b")))
	waitDropped(t, b, 2)
	require.EqualValues(t, 1, s.calls.Load(), "a permanent error must be sent exactly once")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = b.Close(ctx)
}

func TestPlainErrorIsStillRetried(t *testing.T) {
	s := &countingSender{err: errors.New("boom")}
	clk := &fakeClock{}
	b, err := New(cfg(s, clk, event.BestEffort))
	require.NoError(t, err)
	require.NoError(t, b.Enqueue([]byte("a")))
	require.NoError(t, b.Enqueue([]byte("b")))
	clk.blockUntil(t, 2)
	clk.advance(time.Second)
	clk.blockUntil(t, 2)
	clk.advance(2 * time.Second)
	waitDropped(t, b, 2)
	require.EqualValues(t, 3, s.calls.Load(), "a plain error uses every attempt (MaxAttempts=3)")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = b.Close(ctx)
}
