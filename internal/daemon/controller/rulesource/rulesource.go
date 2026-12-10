// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

// Package rulesource holds the controller's in-memory, immutable snapshot of
// compiled session rule sets (masking and guardrails). It is the controller
// half of #410. Nothing calls it yet: AuthorizeSession does not read a snapshot,
// so no session receives a rule set from here (enforcement-first). Until the
// config feeds it, Get reports that no snapshot exists, which is the fail-closed
// state for targets that require a rule set.
//
// Rules come from static controller configuration only, never from a request.
// Events and errors carry kinds and fixed reasons, never rule sources.
package rulesource

import (
	"errors"
	"sync"

	services "github.com/paktek123/boundary-unlimited/internal/gen/controller/servers/services"
)

// Errors. They never carry rule sources or compiled bytes.
var (
	// ErrNoSnapshot is returned when no snapshot is loaded or it has no set
	// for the requested kind. A caller that requires the set must refuse.
	ErrNoSnapshot = errors.New("rulesource: no rule set snapshot loaded")
	// ErrReloadRefused is returned when a reload failed. The previous snapshot
	// is kept.
	ErrReloadRefused = errors.New("rulesource: reload refused, previous snapshot kept")
	// ErrNoCompiler is returned by NewHolder when no compiler is given.
	ErrNoCompiler = errors.New("rulesource: no compiler")
)

// Compiler compiles one source for kind. It returns the compiled bytes and
// the hash the worker will verify. It must fail for an empty or invalid source.
type Compiler func(kind services.SessionRuleSet_Kind, source []byte) (compiled []byte, hash string, err error)

// Set is one compiled rule set with its hash. Callers get copies.
type Set struct {
	Kind     services.SessionRuleSet_Kind
	Compiled []byte
	Hash     string
}

// snapshot is immutable once published.
type snapshot struct {
	sets map[services.SessionRuleSet_Kind]Set
}

// Holder keeps the last good snapshot. It is safe for concurrent use.
type Holder struct {
	mu      sync.RWMutex
	cur     *snapshot
	compile Compiler
}

// NewHolder returns an empty holder that compiles with compile.
func NewHolder(compile Compiler) (*Holder, error) {
	if compile == nil {
		return nil, ErrNoCompiler
	}
	return &Holder{compile: compile}, nil
}

// Reload compiles every source and, only when all of them compile, replaces the
// current snapshot. Any failure keeps the previous snapshot and returns
// ErrReloadRefused. The returned error never includes a source.
func (h *Holder) Reload(sources map[services.SessionRuleSet_Kind][]byte) error {
	// An empty reload would drop every previously loaded kind, so refuse it
	// and keep the last good snapshot.
	if len(sources) == 0 {
		return ErrReloadRefused
	}
	next := &snapshot{sets: make(map[services.SessionRuleSet_Kind]Set, len(sources))}
	for kind, src := range sources {
		if len(src) == 0 {
			return ErrReloadRefused
		}
		compiled, hash, err := h.compile(kind, src)
		if err != nil || len(compiled) == 0 || hash == "" {
			return ErrReloadRefused
		}
		next.sets[kind] = Set{
			Kind:     kind,
			Compiled: append([]byte(nil), compiled...),
			Hash:     hash,
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = next
	return nil
}

// Get returns a copy of the set for kind. It returns ErrNoSnapshot when no
// snapshot is loaded or the kind is absent.
func (h *Holder) Get(kind services.SessionRuleSet_Kind) (Set, error) {
	h.mu.RLock()
	cur := h.cur
	h.mu.RUnlock()
	if cur == nil {
		return Set{}, ErrNoSnapshot
	}
	s, ok := cur.sets[kind]
	if !ok {
		return Set{}, ErrNoSnapshot
	}
	s.Compiled = append([]byte(nil), s.Compiled...)
	return s, nil
}
