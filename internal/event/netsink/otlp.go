// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package netsink

import (
	"fmt"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/event"
	"github.com/paktek123/boundary-unlimited/internal/event/otlpsink"
	"github.com/paktek123/boundary-unlimited/internal/notify/sender"
)

// NewOTLP builds the pipeline for an otlp sink. cfg must already have passed
// cfg.Validate; this function re-validates it, resolves every header secret
// reference and fails closed when one cannot be read.
func NewOTLP(cfg *event.OTLPSinkTypeConfig, deps Deps) (*Sink, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: missing otlp config", ErrBuild)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid otlp config", ErrBuild)
	}
	resolve := deps.ResolveSecret
	if resolve == nil {
		resolve = sender.DefaultSecretResolver
	}
	headers := make(map[string]string, len(cfg.Headers))
	for name, ref := range cfg.Headers {
		value, err := resolve(ref)
		if err != nil || len(value) == 0 {
			return nil, fmt.Errorf("%w: otlp header unavailable", ErrBuild)
		}
		headers[name] = string(value)
	}
	var timeout time.Duration
	if cfg.Timeout != "" {
		d, err := time.ParseDuration(cfg.Timeout)
		if err != nil {
			return nil, fmt.Errorf("%w: otlp timeout", ErrBuild)
		}
		timeout = d
	}
	batch := cfg.BatchSize
	if batch == 0 {
		batch = BatchSize
	}
	s, err := otlpsink.New(otlpsink.Config{
		URL:      cfg.URL,
		Headers:  headers,
		Timeout:  timeout,
		RootCAs:  deps.RootCAs,
		Resolver: deps.Resolver,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: otlp transport", ErrBuild)
	}
	b, err := newQueue(s, batch)
	if err != nil {
		return nil, err
	}
	return &Sink{b: b}, nil
}
