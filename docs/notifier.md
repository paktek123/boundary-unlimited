# `notifier` controller configuration

Destinations for approval notifications (Slack, Teams, generic webhook). One
labelled block per destination:

```hcl
notifier "ops-slack" {
  type   = "slack"                    # webhook | slack | teams
  url    = "https://hooks.slack.com/services/..."
  secret = "env://NOTIFY_SECRET"      # or file:///abs/path; inline secrets are rejected
  events = ["requested", "approved"]  # optional; omit to receive every kind
}
```

`events` is an optional allow-list of notification kinds: `requested`,
`approved`, `denied`, `expired`, `cancelled`. The destination receives only
those kinds; the fan-out enforces this per destination. An unknown or duplicate
kind, or an empty list, stops the controller from starting. Omit the key to
receive all kinds.

The controller refuses to start (error text never contains the URL or secret) when:

- the URL is not https or contains userinfo;
- `secret` is not an `env://NAME` or absolute `file://` reference;
- the type is unknown, the name is duplicated, or a block has any other key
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

## Email

`type = "email"` sends a fixed-content message over SMTP for each access
request notification (design: [docs/rfc/notifications-email.md](rfc/notifications-email.md)).

```hcl
notifier "mail" {
  type               = "email"
  host               = "smtp.example.com"
  port               = 465
  tls_mode           = "implicit"            # or "starttls"; mandatory, no default
  from               = "boundary@example.com"
  to                 = ["ops@example.com"]
  username           = "mailer"              # optional
  password           = "env://SMTP_PASSWORD" # env:// or absolute file://, never inline
  controller_address = "https://boundary.example.com"
  events             = ["requested"]         # optional kind allow-list
}
```

Operator checklist:

- `tls_mode` is required. There is no plaintext mode and no key to skip
  certificate verification; TLS 1.2 or later and the host name are always
  checked, and authentication happens only after TLS.
- The password is only an `env://` or absolute `file://` reference. An inline
  password is rejected. Unknown keys (such as `skip_verify` or `url`) fail the
  load.
- The connection goes through the guarded dialer: loopback, private,
  link-local and metadata addresses are refused.
- `from`, `to` and `controller_address` come only from this stanza. Messages
  use fixed templates and carry only the kind and the request id (no
  justification, user or target text).
- Each destination has a rate limit (30 messages per minute, burst 10); excess
  messages are dropped. All email destinations of a controller also share one cap
  (60 messages per minute, burst 20); a message must pass both. Three consecutive failures write one fixed-reason
  system event (destination index and recipient count only), then at most one
  per 10 minutes.
- If an email destination cannot be built (invalid settings, unreadable
  password reference), the controller does not register the access-request
  API and writes a fixed-reason system event (fail closed). The controller
  itself keeps running; it does not refuse to start.
- Email is configured only here: there is no API, CLI or database setting.
