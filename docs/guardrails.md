# Guardrails for proxied sessions (status and operator notes)

Tracking: epic #88. Design: [docs/rfc/guardrails.md](rfc/guardrails.md).

> **Status: not configurable yet.** Guardrails are implemented as a library and
> as an option of the worker's `ssh` proxy handler, which takes its rules from
> the controller-authorized session input. No API, CLI or controller setting
> can define guardrail rules yet, and the worker does not select the `ssh`
> handler for any session, so no running deployment blocks or reviews anything.
> This page will be updated when rules can be configured.

## Not yet available

Rule definition through the API/CLI, scope-level rule inheritance in the
controller, and guardrails for protocols other than `ssh`.
