# Kubernetes target (status and operator notes)

Tracking: epic #22, issue #27. Design: [docs/rfc/kubernetes-target.md](rfc/kubernetes-target.md).

> **Status: not available yet.** The controller handler for `kubernetes`
> targets (`internal/daemon/controller/handlers/targets/kubernetes`) is merged
> as a library but is not imported by the controller binary, so the API, SDK and
> CLI cannot create one and no session can be authorized for it. Registration
> lands together with its service-level database tests. Even then the worker
> relay refuses every kubernetes session until its input decoder is installed
> (issue #26). There are no recording or credential injection options;
> credential sources are limited to the `brokered` purpose.
> **Status: creatable, no sessions yet.** The controller handler for `kubernetes`
> targets (`internal/daemon/controller/handlers/targets/kubernetes`) is linked into
> the binary, so targets can be created and updated through the API. The worker
> relay has its session input decoder installed, but the controller does not send a
> `KubernetesSessionInput` yet (issue #397 is open), so every kubernetes session is
> still refused before any byte is relayed. There are no recording or credential
> injection options; credential sources are limited to the `brokered` purpose.

## What is merged (not enabled)

| Area | Location |
|---|---|
| Target subtype package (store, repository tests) | `internal/target/kubernetes` |
| Inert `target_kubernetes` table (migration 113) | `internal/db/schema/migrations/oss/postgres` |
| `KubernetesTargetAttributes` API proto message (`default_port`, `default_client_port` only: no recording or credential-injection options) and its regenerated SDK pb; no handler uses it yet | `internal/proto/controller/api/resources/targets`, `sdk/pbs` |
| Worker relay to a Kubernetes API server over mandatory, verified TLS; registered as a proxy handler that refuses every session (fail closed) until a session input decoder is installed | `internal/daemon/worker/proxy/kube` |
| Inert `target_kubernetes` table (migration 113; migration 122 adds the trust columns below) | `internal/db/schema/migrations/oss/postgres` |
| `KubernetesTargetAttributes` API proto message (`default_port`, `default_client_port` only: no recording or credential-injection options) and its regenerated SDK pb; no handler uses it yet | `internal/proto/controller/api/resources/targets`, `sdk/pbs` |
| Target handler for `kubernetes` targets (create/update with fail-closed port validation, `brokered`-only credential sources); linked into the controller binary by the #336 registration change; targets are creatable and updatable (no sessions) | `internal/daemon/controller/handlers/targets/kubernetes` |
| Storage for the API server trust material: nullable `ca_certificate` (PEM of public CA certificates, at most 64 KiB) and `tls_server_name` (at most 253 characters, no whitespace) columns on `target_kubernetes` (migration 122), and the validators that accept only CERTIFICATE PEM blocks and a plain DNS name (`validateCACertificate`, `validateTLSServerName`). Columns and validators only: no domain field, API attribute or controller code uses them yet, so nothing is enforced from them today | `internal/db/schema/migrations/oss/postgres/122`, `internal/target/kubernetes/tls_material.go` |
| Worker relay to a Kubernetes API server over mandatory, verified TLS; registered as a proxy handler that refuses every session (fail closed) | `internal/daemon/worker/proxy/kube` |
| `KubernetesSessionInput` message (non-secret fields only) and its fail-closed worker decoder, installed as the proxy's input decoder. Nothing on the controller side builds the message yet | `internal/proto/controller/servers/services/v1/kubernetes_session_input.proto`, `internal/daemon/worker/proxy/kube/session_input.go` |
| Kubeconfig builder: TLS-verifying, written to a private 0600 temp file, exec-plugin kubeconfigs rejected | `internal/cmd/commands/connect` (`kubeconfig.go`) |
| Parsing of a brokered Kubernetes credential for `boundary-unlimited connect kube` | `internal/cmd/commands/connect/kubecreds` |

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

The SDK options and `boundary-unlimited targets create kubernetes` (issue #25, PRs #328
and #329), the session input decoder that lets the registered worker proxy relay a session,
and the `boundary-unlimited connect kube` flags (issue #26). Until the decoder exists
the registered handler (`internal/daemon/worker/proxy/kube/register.go`)
refuses every session before relaying any byte.
* **Controller session input.** Nothing builds the `KubernetesSessionInput`
  during session authorization, so no kubernetes session can be relayed yet
  (issue #397). Until then the registered worker handler
  (`internal/daemon/worker/proxy/kube/register.go`) refuses every session with
  "missing kubernetes session input" before relaying any byte.
* **`boundary-unlimited connect kube` flags** and the end-to-end session path (issue #26).
