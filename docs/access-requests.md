# Just-in-time access requests (status and operator notes)

Tracking: epic #3, issue #18. Design: [docs/rfc/access-requests.md](rfc/access-requests.md).

> **Status: opt-in.** The access-request API is registered by the controller
> only when the `access_requests` stanza is present, `enabled = true` and the
> policy and notifier (if configured) build; otherwise it stays unregistered
> (fail closed). Every RPC requires an explicit `access_requests:*` grant.
> Revoke is not supported. This page records what exists and the rules the
> feature keeps.

## CLI and Go SDK

The `hadd access-requests` commands (`create`, `read`, `list`, `approve`,
`deny`, `cancel`, `revoke`) and the Go SDK package `api/accessrequests` talk to
the access-request API. Against a controller where `access_requests` is absent
or disabled the API is not registered and the commands report a server error.
The CLI makes no authorization decision: the controller enforces explicit
`access-request` grants on every RPC, refuses self-approval and hides other
users' requests. `revoke` is refused by the server (not supported).

* `create` takes `-scope-id`, `-grant` (repeatable), `-duration-seconds` (an
  integer or a duration such as `1h`) and `-justification`. It has no name or
  description. Its generated `-h` usage example still mentions name and
  description; ignore it.
* `approve`, `deny`, `cancel` and `revoke` take `-id` and an optional
  `-version`; without it the command reads the request first (check-and-set).
  `revoke` may be refused by the server until it is supported.

## Configuration stanza (`access_requests`)

The optional `access_requests` block is parsed at startup
(`internal/cmd/config/access_requests.go`). It is disabled by default.

```hcl
access_requests {
  enabled = true
  max_ttl = "1h"
}
```

| Key | Meaning |
|---|---|
| `enabled` | `false` by default. When `false` nothing is built and the API stays unregistered. |
| `max_ttl` | Caps the approved duration. Required, and must be greater than zero, when `enabled` is `true`. |

`default_ttl` and `require_justification` are rejected with a
"not yet supported" error. No approval code enforces them yet, so accepting them
would silently do nothing. Setting `enabled = true` registers the API (see the
status above).

## Not yet available

The adapter relies on an `ActorResolver`. `VerifiedActorResolver`
(`internal/daemon/controller/handlers/accessrequests/verified_actor.go`, issue
#338) implements it over `auth.Verify`: the actor id comes from the verified
result, anonymous and recovery-token callers are refused with one fixed error,
and `CanApprove` is true only when the verified ACL holds an explicit `approve`
grant of the form `ids=*;type=access-request;actions=approve` on the request's
stored scope (wildcard type or action grants never qualify). It is the
resolver the registered service uses.

Not available: revoke and any UI. The grant overlay is merged as a library; this
page does not claim it is applied at `authorize-session` in the running
controller.
