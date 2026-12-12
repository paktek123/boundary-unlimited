# `notifier` controller configuration

Destinations for approval notifications (Slack, Teams, generic webhook). One
labelled block per destination:

```hcl
notifier "ops-slack" {
  type   = "slack"                    # webhook | slack | teams
  url    = "https://hooks.slack.com/services/..."
  secret = "env://NOTIFY_SECRET"      # or file:///abs/path; inline secrets are rejected
  events = ["requested", "approved"]  # optional allow-list; omit for all kinds
}
```

`events` is an optional allow-list of notification kinds: `requested`,
`approved`, `denied`, `expired` and `cancelled`. The destination is only sent
events of the listed kinds (a per-destination filter in the fan-out,
`notify.NewKindFilter`). Omitting the key sends every kind. An unknown kind, a
duplicate, an empty string or an empty list stops startup: an empty list is
refused rather than read as "all kinds" or "none".

The controller refuses to start (error text never contains the URL or secret) when:

- the URL is not https or contains userinfo;
- `secret` is not an `env://NAME` or absolute `file://` reference;
- the type is unknown, the name is duplicated, `events` is invalid, or a block has any other key
  (there is deliberately no `skip_verify` or TLS option);
- the resolved secret is shorter than 16 bytes or cannot be read.

Senders use the guarded dialer: destinations resolving to loopback, private,
link-local or metadata addresses are refused at dial time.

Status: **accepted.** At controller startup the validated destinations are built
into one fan-out (`sender.BuildFanOut`) and handed to the access-request service,
which notifies on committed transitions (Refs #346). Delivery is best-effort: a
failed notification never changes request state. If the fan-out cannot be built,
the access-request API is not registered (fail closed) and a fixed-reason system
event is written.

## Email (not yet supported)

An SMTP `email` sender is designed in [docs/rfc/notifications-email.md](rfc/notifications-email.md).
It is **not yet supported**: `type = "email"` is still rejected, and no `email`
key is accepted until the enforcing sender code, tests and docs have merged.
