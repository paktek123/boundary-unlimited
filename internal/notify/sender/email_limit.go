// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Defaults for the email rate limit and failure reporting.
const (
	DefaultEmailRatePerMinute = 30
	DefaultEmailBurst         = 10
	// DefaultEmailGlobalRatePerMinute and DefaultEmailGlobalBurst bound all
	// email destinations of one controller together.
	DefaultEmailGlobalRatePerMinute = 60
	DefaultEmailGlobalBurst         = 20
	// EmailFailureThreshold is the number of consecutive delivery failures
	// after which a failure event is reported.
	EmailFailureThreshold = 3
	// EmailFailureEventInterval is the minimum time between failure events.
	EmailFailureEventInterval = 10 * time.Minute
)

// ErrInvalidEmailLimiter is returned for an invalid limiter configuration.
var ErrInvalidEmailLimiter = errors.New("sender: invalid email limiter configuration")

// ErrEmailRateLimited is returned for a message dropped by the limiter. It
// carries no message, address or host text.
var ErrEmailRateLimited = errors.New("sender: email rate limit exceeded, message dropped")

// EmailSender sends one rendered message. Implementations must never put
// addresses, hosts, credentials or server reply text into returned errors.
type EmailSender interface {
	Send(ctx context.Context, msg []byte) error
}

// EmailFailureEvent is reported after repeated delivery failures. It
// carries the number of recipients and the index of the destination only:
// never an address, host, credential or server reply text.
type EmailFailureEvent struct {
	DestinationIndex int
	RecipientCount   int
	// ConsecutiveFails is the running count of consecutive failures when the
	// event fires, not the count since the previous event.
	ConsecutiveFails int
}

// EmailCap is a token bucket shared by every email destination built by one
// BuildFanOut call. It bounds the total mail a controller can send through the
// relay however many destinations are configured.
type EmailCap struct {
	mu     sync.Mutex
	now    func() time.Time
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

// NewEmailCap returns a shared cap. Zero rate and burst select the defaults;
// now nil selects time.Now. A negative rate or burst is refused.
func NewEmailCap(ratePerMinute, burst int, now func() time.Time) (*EmailCap, error) {
	if ratePerMinute < 0 || burst < 0 {
		return nil, ErrInvalidEmailLimiter
	}
	if ratePerMinute == 0 {
		ratePerMinute = DefaultEmailGlobalRatePerMinute
	}
	if burst == 0 {
		burst = DefaultEmailGlobalBurst
	}
	if now == nil {
		now = time.Now
	}
	return &EmailCap{now: now, rate: float64(ratePerMinute), burst: float64(burst), tokens: float64(burst), last: now()}, nil
}

func (c *EmailCap) take() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if d := now.Sub(c.last); d > 0 {
		c.tokens += d.Minutes() * c.rate
		if c.tokens > c.burst {
			c.tokens = c.burst
		}
		c.last = now
	}
	if c.tokens < 1 {
		return false
	}
	c.tokens--
	return true
}

// EmailLimiterConfig configures NewEmailLimiter. Zero rate and burst select
// the defaults. Now nil selects time.Now. OnFailure may be nil. Cap, when set,
// is shared by all destinations: a message must pass both the destination
// bucket and the cap, otherwise it is dropped.
type EmailLimiterConfig struct {
	DestinationIndex int
	RecipientCount   int
	RatePerMinute    int
	Burst            int
	Now              func() time.Time
	OnFailure        func(EmailFailureEvent)
	Cap              *EmailCap
}

// emailLimiter wraps an EmailSender with a per-destination token bucket and
// failure reporting. Excess messages are dropped (best effort, like the
// fan-out); a drop is an error to the caller of Send but never changes
// request state because delivery is already best effort.
type emailLimiter struct {
	next EmailSender
	cfg  EmailLimiterConfig

	mu        sync.Mutex
	tokens    float64
	last      time.Time
	fails     int
	lastEvent time.Time
}

// NewEmailLimiter returns next wrapped in the limiter. A nil next or a
// negative rate or burst is refused.
func NewEmailLimiter(next EmailSender, cfg EmailLimiterConfig) (EmailSender, error) {
	if next == nil || cfg.RatePerMinute < 0 || cfg.Burst < 0 || cfg.RecipientCount < 0 || cfg.DestinationIndex < 0 {
		return nil, ErrInvalidEmailLimiter
	}
	if cfg.RatePerMinute == 0 {
		cfg.RatePerMinute = DefaultEmailRatePerMinute
	}
	if cfg.Burst == 0 {
		cfg.Burst = DefaultEmailBurst
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &emailLimiter{next: next, cfg: cfg, tokens: float64(cfg.Burst), last: cfg.Now()}, nil
}

func (l *emailLimiter) take() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.Now()
	if d := now.Sub(l.last); d > 0 {
		l.tokens += d.Minutes() * float64(l.cfg.RatePerMinute)
		if limit := float64(l.cfg.Burst); l.tokens > limit {
			l.tokens = limit
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func (l *emailLimiter) record(err error) {
	l.mu.Lock()
	var ev *EmailFailureEvent
	if err == nil {
		l.fails = 0
	} else {
		l.fails++
		now := l.cfg.Now()
		if l.fails >= EmailFailureThreshold && (l.lastEvent.IsZero() || now.Sub(l.lastEvent) >= EmailFailureEventInterval) {
			l.lastEvent = now
			ev = &EmailFailureEvent{
				DestinationIndex: l.cfg.DestinationIndex,
				RecipientCount:   l.cfg.RecipientCount,
				ConsecutiveFails: l.fails,
			}
		}
	}
	l.mu.Unlock()
	if ev != nil && l.cfg.OnFailure != nil {
		l.cfg.OnFailure(*ev)
	}
}

// Send implements EmailSender.
func (l *emailLimiter) Send(ctx context.Context, msg []byte) error {
	if !l.take() {
		return ErrEmailRateLimited
	}
	if l.cfg.Cap != nil && !l.cfg.Cap.take() {
		return ErrEmailRateLimited
	}
	err := l.next.Send(ctx, msg)
	l.record(err)
	if err != nil {
		// The wrapped error is dropped: it could carry server text.
		return errors.New("sender: email delivery failed")
	}
	return nil
}
