// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeEmailSender struct {
	calls int
	err   error
}

func (f *fakeEmailSender) Send(context.Context, []byte) error { f.calls++; return f.err }

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newTestLimiter(t *testing.T, s EmailSender, c *fakeClock, ev *[]EmailFailureEvent) EmailSender {
	t.Helper()
	l, err := NewEmailLimiter(s, EmailLimiterConfig{
		DestinationIndex: 2, RecipientCount: 3, Now: c.now,
		OnFailure: func(e EmailFailureEvent) { *ev = append(*ev, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestEmailLimiterBurstDropRefill(t *testing.T) {
	f := &fakeEmailSender{}
	c := &fakeClock{t: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)}
	var ev []EmailFailureEvent
	l := newTestLimiter(t, f, c, &ev)
	for i := 0; i < DefaultEmailBurst; i++ {
		if err := l.Send(context.Background(), []byte("m")); err != nil {
			t.Fatalf("burst send %d: %v", i, err)
		}
	}
	if err := l.Send(context.Background(), []byte("m")); !errors.Is(err, ErrEmailRateLimited) {
		t.Fatalf("want rate limited, got %v", err)
	}
	if f.calls != DefaultEmailBurst {
		t.Fatalf("calls = %d", f.calls)
	}
	c.t = c.t.Add(2 * time.Second) // 30/min refills one token per 2s
	if err := l.Send(context.Background(), []byte("m")); err != nil {
		t.Fatalf("after refill: %v", err)
	}
	if err := l.Send(context.Background(), []byte("m")); !errors.Is(err, ErrEmailRateLimited) {
		t.Fatalf("want rate limited again, got %v", err)
	}
}

func TestEmailLimiterFailureEvents(t *testing.T) {
	f := &fakeEmailSender{err: errors.New("550 rcpt alice@example.com rejected by smtp.example.com password=hunter2")}
	c := &fakeClock{t: time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)}
	var ev []EmailFailureEvent
	l := newTestLimiter(t, f, c, &ev)
	var errs []error
	for i := 0; i < 5; i++ {
		errs = append(errs, l.Send(context.Background(), []byte("m")))
		c.t = c.t.Add(time.Second)
	}
	if len(ev) != 1 || ev[0].ConsecutiveFails != EmailFailureThreshold || ev[0].DestinationIndex != 2 || ev[0].RecipientCount != 3 {
		t.Fatalf("want exactly one event at threshold, got %+v", ev)
	}
	c.t = c.t.Add(EmailFailureEventInterval)
	_ = l.Send(context.Background(), []byte("m"))
	if len(ev) != 2 {
		t.Fatalf("want a second event after the interval, got %d", len(ev))
	}
	// Success resets the count.
	f.err = nil
	_ = l.Send(context.Background(), []byte("m"))
	f.err = errors.New("x")
	c.t = c.t.Add(EmailFailureEventInterval)
	_ = l.Send(context.Background(), []byte("m"))
	_ = l.Send(context.Background(), []byte("m"))
	if len(ev) != 2 {
		t.Fatalf("two failures after a success must not emit, got %d", len(ev))
	}
	// Canary: nothing from the sender error reaches events or returned errors.
	all := fmt.Sprintf("%+v", ev)
	for _, e := range errs {
		all += e.Error()
	}
	for _, leak := range []string{"alice", "example.com", "hunter2", "550", "smtp"} {
		if strings.Contains(all, leak) {
			t.Fatalf("output leaks %q: %s", leak, all)
		}
	}
}

func TestNewEmailLimiterRefusals(t *testing.T) {
	if _, err := NewEmailLimiter(nil, EmailLimiterConfig{}); err == nil {
		t.Fatal("nil sender accepted")
	}
	if _, err := NewEmailLimiter(&fakeEmailSender{}, EmailLimiterConfig{RatePerMinute: -1}); err == nil {
		t.Fatal("negative rate accepted")
	}
	for name, cfg := range map[string]EmailLimiterConfig{
		"burst":       {Burst: -1},
		"recipients":  {RecipientCount: -1},
		"destination": {DestinationIndex: -1},
	} {
		if _, err := NewEmailLimiter(&fakeEmailSender{}, cfg); err == nil {
			t.Fatalf("negative %s accepted", name)
		}
	}
}

func TestEmailCapSharedAcrossDestinations(t *testing.T) {
	c := &fakeClock{t: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	shared, err := NewEmailCap(60, 3, c.now)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEmailSender{}
	var lims []EmailSender
	for i := 0; i < 2; i++ {
		l, err := NewEmailLimiter(f, EmailLimiterConfig{DestinationIndex: i, Now: c.now, Cap: shared})
		if err != nil {
			t.Fatal(err)
		}
		lims = append(lims, l)
	}
	// Each destination alone could send its burst of 10; the cap allows 3 in total.
	sent := 0
	for i := 0; i < 8; i++ {
		if err := lims[i%2].Send(context.Background(), []byte("m")); err == nil {
			sent++
		} else if !errors.Is(err, ErrEmailRateLimited) {
			t.Fatalf("unexpected error %v", err)
		}
	}
	if sent != 3 || f.calls != 3 {
		t.Fatalf("sent %d, calls %d, want 3", sent, f.calls)
	}
	c.t = c.t.Add(time.Second) // 60/min refills one token per second
	if err := lims[0].Send(context.Background(), []byte("m")); err != nil {
		t.Fatalf("after refill: %v", err)
	}
	if _, err := NewEmailCap(-1, 0, nil); err == nil {
		t.Fatal("negative rate must be refused")
	}
}
