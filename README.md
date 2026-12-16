<img alt="hadd" src="boundary-unlimited.png" width="500px"/>

# hadd (Boundary Unlimited)

hadd is a community-maintained fork of Boundary Community Edition (CE). HashiCorp is no longer updating Boundary CE, and the upstream repository has been archived. For now, this fork is maintained by [@paktek123](https://github.com/paktek123) with the help of Claude.

The project is called Boundary Unlimited, the command line program is `hadd`, and the Go module is `github.com/paktek123/hadd`.

The community is free to contribute. Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Status

- This fork is independent and is not affiliated with or supported by HashiCorp.
- There are no guarantees about release cadence, maintenance, or security patches.
- If you run this in production, evaluate whether it meets your operational, security, and compliance requirements.

## What is different from Boundary CE

- **Names.** The binary is `hadd` instead of `boundary`. Environment variables start with `HADD_` instead of `BOUNDARY_`, and the CLI warns when it sees an old one. The client cache directory is `~/.hadd`. Saved logins from `boundary` are not reused, so authenticate again.
- **Database.** The schema version table is `hadd_schema_version`. A database initialized by Boundary CE is not recognized, so initialize a new one.
- **Go module.** The main and `api` modules are under `github.com/paktek123/hadd`. The `sdk` module keeps `github.com/hashicorp/boundary/sdk`, because the external host and storage plugin libraries import it.
- **Added features.** Each page below says what is working and what is not built yet, so read it before relying on a feature.

  | Feature | Page |
  |---|---|
  | Just-in-time access requests | [docs/access-requests.md](docs/access-requests.md) |
  | SSH credential injection | [docs/ssh-credential-injection.md](docs/ssh-credential-injection.md) |
  | SSH host key policy | [docs/ssh-host-key-policy.md](docs/ssh-host-key-policy.md) |
  | SSH session recording | [docs/ssh-session-recording.md](docs/ssh-session-recording.md) |
  | Kubernetes target | [docs/kubernetes-target.md](docs/kubernetes-target.md) |
  | Runbooks | [docs/runbooks.md](docs/runbooks.md) |
  | Data masking | [docs/data-masking.md](docs/data-masking.md) |
  | Guardrails | [docs/guardrails.md](docs/guardrails.md) |
  | Notifier configuration | [docs/notifier.md](docs/notifier.md) |
  | Policy engine configuration | [docs/policy-engine.md](docs/policy-engine.md) |
  | SIEM event sinks | [docs/event-sinks.md](docs/event-sinks.md) |

## Build and test

You need the Go version in [.go-version](.go-version).

```bash
make build-no-ui
```

This builds the binary into `bin/hadd` without the admin UI. `make build` also builds the UI, which needs a Node toolchain. Tests need PostgreSQL:

```bash
make test-database-up
make test
```

To run one package, use `go test -run TestName ./internal/pkg/...`. See [CLAUDE.md](CLAUDE.md) for the formatting, linting and code generation commands.

## Licensing

Most of the code is upstream Boundary code under BUSL-1.1 or MPL-2.0. Code written for this fork is MIT. [NOTICE.md](NOTICE.md) lists which packages are which.

## Looking for supported Boundary?

For production-scale governance, compliance, session recording, enterprise support, and HashiCorp's ongoing Boundary development, see HCP Boundary or Boundary Enterprise.
