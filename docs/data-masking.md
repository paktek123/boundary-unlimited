# Data masking for proxied sessions (status and operator notes)

Tracking: epic #87. Design: [docs/rfc/data-masking.md](rfc/data-masking.md).

> **Status: not configurable yet.** Masking is implemented as a library and as
> an option of the worker's `ssh` proxy handler, which takes its rules from
> the controller-authorized session input. No API, CLI or controller setting
> can define masking rules yet, so no running deployment masks anything. This
> page will be updated when rules can be configured.

## Not yet available

Rule definition through the API/CLI, scope-level policy inheritance in the
controller, and masking for protocols other than `ssh`.
