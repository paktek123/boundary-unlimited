// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package notify

import (
	"context"
	"fmt"
	"strings"
)

// ErrInvalidKindFilter is returned for an unknown or duplicate kind. Its text
// is fixed: it never names a destination URL or secret.
var ErrInvalidKindFilter = fmt.Errorf("notify: invalid kind filter")

const accessRequestTypePrefix = "access_request."

// ValidKind reports whether k is a known access request notification kind.
func ValidKind(k Kind) bool {
	_, ok := summaries[k]
	return ok
}

// kindFilter forwards only events of the allowed kinds to the wrapped
// Notifier. An event of any other kind is dropped and reported as delivered.
type kindFilter struct {
	next    Notifier
	allowed map[string]struct{} // event types
}

// NewKindFilter wraps next so it receives only events of the given kinds. An
// empty kinds list returns next unchanged (all kinds). A nil next, an unknown
// kind or a duplicate kind is an error (fail closed).
func NewKindFilter(next Notifier, kinds ...Kind) (Notifier, error) {
	if next == nil {
		return nil, ErrInvalidKindFilter
	}
	if len(kinds) == 0 {
		return next, nil
	}
	allowed := make(map[string]struct{}, len(kinds))
	for _, k := range kinds {
		t := accessRequestTypePrefix + string(k)
		if !ValidKind(k) {
			return nil, fmt.Errorf("%w: unknown kind", ErrInvalidKindFilter)
		}
		if _, dup := allowed[t]; dup {
			return nil, fmt.Errorf("%w: duplicate kind", ErrInvalidKindFilter)
		}
		allowed[t] = struct{}{}
	}
	return &kindFilter{next: next, allowed: allowed}, nil
}

// Notify implements Notifier.
func (f *kindFilter) Notify(ctx context.Context, e Event) error {
	if _, ok := f.allowed[e.Type]; !ok || !strings.HasPrefix(e.Type, accessRequestTypePrefix) {
		return nil
	}
	return f.next.Notify(ctx, e)
}
