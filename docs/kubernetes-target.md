# Kubernetes target (status and operator notes)

Tracking: epic #22, issue #27. Design: [docs/rfc/kubernetes-target.md](rfc/kubernetes-target.md).

> **Status: not available yet.** The controller handler for `kubernetes`
> targets (`internal/daemon/controller/handlers/targets/kubernetes`) is linked
> into the controller binary once issue #336 lands; the service-level database tests
> live in the same package (`target_service_test.go`). Until that merge the API, SDK and CLI cannot
> create one and no session can be authorized for it. Once linked, the handler lets a target be created and updated, but
> the worker relay refuses every kubernetes session until its input decoder is
> installed (issue #26). There are no recording or credential injection options;
> credential sources are limited to the `brokered` purpose.

## What is merged (not enabled)

| Area | Location |
|---|---|
| Target subtype package (store, repository tests) | `internal/target/kubernetes` |
| Inert `target_kubernetes` table (migration 113) | `internal/db/schema/migrations/oss/postgres` |
| `KubernetesTargetAttributes` API proto message (`default_port`, `default_client_port` only: no recording or credential-injection options) and its regenerated SDK pb; no handler uses it yet | `internal/proto/controller/api/resources/targets`, `sdk/pbs` |
| Target handler for `kubernetes` targets (create/update with fail-closed port validation, `brokered`-only credential sources); linked into the controller binary by the #336 registration change; creatable (no sessions) once that lands | `internal/daemon/controller/handlers/targets/kubernetes` |
| Worker relay to a Kubernetes API server over mandatory, verified TLS; registered as a proxy handler that refuses every session (fail closed) until a session input decoder is installed | `internal/daemon/worker/proxy/kube` |
| Kubeconfig builder: TLS-verifying, written to a private 0600 temp file, exec-plugin kubeconfigs rejected | `internal/cmd/commands/connect` (`kubeconfig.go`) |
| Parsing of a brokered Kubernetes credential for `boundary connect kube` | `internal/cmd/commands/connect/kubecreds` |

## Properties the feature keeps

* **Verified TLS only.** The worker relay and the generated kubeconfig always
  verify the API server certificate; there is no `insecure-skip-tls-verify`
  option.
* **No exec plugins.** A kubeconfig that runs an external command is rejected,
  so a credential cannot make the client run programs.
* **Private local files.** Generated kubeconfigs are created with mode 0600 and
  removed when the connection ends.
* **Credentials are brokered**, not stored in the kubeconfig by the target.

## Not yet available

The SDK options and `boundary targets create kubernetes` (issue #25; re-landed
in PR #393, not yet on main), the session input decoder that lets the registered worker proxy relay a session,
and the `boundary connect kube` flags (issue #26). Until the decoder exists
the registered handler (`internal/daemon/worker/proxy/kube/register.go`)
refuses every session before relaying any byte.
