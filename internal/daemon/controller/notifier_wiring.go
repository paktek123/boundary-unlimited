// Copyright hadd contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/paktek123/hadd/internal/errors"
	"github.com/paktek123/hadd/internal/event"
	"github.com/paktek123/hadd/internal/notify"
	"github.com/paktek123/hadd/internal/notify/sender"
)

// errNotifierBuild is the only error text startup sees when the notifier
// cannot be built. The cause is reported to the system event stream by
// destination count only and never carries a URL, secret reference or secret.
const errNotifierBuildMsg = "notifier could not be built"

// buildNotifier builds the notifier fan-out from the configured destinations.
// With no destinations it returns nil, nil (no notifications; the request flow
// is unaffected). Any invalid destination, unresolvable secret or rejected
// URL fails the build (private addresses are refused at send time by the
// guarded dialer of the senders) so that the access-request API is not
// registered, instead of running without the configured notifications. The
// result is handed to the access-request Service by buildAccessRequestServer.
func buildNotifier(ctx context.Context, dests []sender.Destination, deps sender.Deps, timeout time.Duration, resolve sender.SecretResolver) (notify.Notifier, error) {
	const op = "controller.buildNotifier"
	if deps.OnEmailFailure == nil {
		// Repeated email delivery failures become a fixed-reason system
		// event carrying the destination index and recipient count only:
		// never an address, host, credential or server reply text.
		deps.OnEmailFailure = func(e sender.EmailFailureEvent) {
			event.WriteSysEvent(ctx, op, "email notification delivery is failing",
				"destination_index", fmt.Sprint(e.DestinationIndex),
				"recipients", fmt.Sprint(e.RecipientCount),
				"consecutive_failures", fmt.Sprint(e.ConsecutiveFails))
		}
	}
	fo, err := sender.BuildFanOut(dests, deps, timeout, resolve)
	if err != nil {
		// Log a fixed reason with the destination count only: the wrapped
		// error is never printed, and destination names are not logged because
		// a name that failed validation is arbitrary operator text.
		event.WriteSysEvent(ctx, op, "notifier could not be built", "destinations", fmt.Sprint(len(dests)))
		return nil, errors.New(ctx, errors.InvalidParameter, op, errNotifierBuildMsg)
	}
	// BuildFanOut returns a nil *FanOut for no destinations; return an untyped
	// nil so the interface is not a non-nil interface holding a nil pointer.
	if fo == nil {
		return nil, nil
	}
	return fo, nil
}
