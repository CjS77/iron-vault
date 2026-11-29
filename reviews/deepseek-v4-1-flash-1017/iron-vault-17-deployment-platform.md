# A17 — Deployment, platform and support

- Crate: `iron-vault`
- Review unit: deployment profiles, process hardening, trusted-path rules and reporting, path metadata, admin/bundle files, host unlock handoff, attempt limit, caller-token generation, clock, recovery reminder, library-error redaction, secret-type assertions
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`opencode`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | Rules are pure and split from the adapter, but `trusted_path` imports `deployment` and the deployment path model (`ServicePaths`) lives in the report module, creating a module-level cycle and inverted ownership. |
| Fit for purpose | 4/5 | Paths, owners, hardening, TOCTOU handling and the handoff are correct and fail closed; the handoff's missing same-file comparison and the uid-0 service-account acceptance are edge gaps. |
| Parsimony | 4/5 | Little speculative structure, but `owner_name`/`group_name` are threaded through three modules and no production adapter ever fills them. |
| DRY | 4/5 | Metadata rules share helpers well; the symlink-depth limit is independently declared in the rule and the adapter. |
| Performance/security | 4/5 | Caps, `O_NOFOLLOW`, `fstat` identity checks, zeroizing reads and no production panics; the uid-0 acceptance and the handoff mode/identity nits are localized. |
| Documentation | 3/5 | Several statements no longer describe the code: the design's profile value list omits `container`, `ServicePaths.profile` is described as an owner, the unsupported-platform contract promises a development warning that is not implemented, and the caution text says only Protected. |
| Design intent | 4/5 | The package, Compose and host-unlock designs are followed closely; the handoff's stricter mode rule and its divergent open-file check are undocumented deviations. |

**Module overall:** 3.9/5 (mean of the seven axes).

## Assessment

This unit resolves the build-time deployment profile into paths, an expected owner and process hardening; owns the trusted-path rules and the Linux metadata adapter; reads administrator-installed files and the host unlock handoff; writes the migration bundle's partial file through the store seam; and supplies the passphrase attempt limiter, caller-token generation, the wall clock, the recovery reminder, library-error labels and the secret-type assertions. Its strongest parts are the pure, table-tested path rules; the careful symlink and hop accounting; the walk-then-open-then-`fstat` handling in `admin_file`; the capped, zeroizing handoff reader; the fail-closed treatment of unsupported profiles and platforms; and the compile-time secret-type guardrails. The weak points are at the edges rather than in the boundary: one design table still lists only two deployment profiles, several doc comments lag the Container profile or the actual unsupported-platform behaviour, the path adapters never resolve account names, the symlink limit is duplicated, and the handoff accepts a swapped-but-compliant file without the identity comparison `admin_file` makes. A manual protected install whose `/etc/passwd` maps `iron-vault` to uid 0 would also run as root, relying on the `.deb` postinst to prevent it. A reader should conclude that the module is careful, well tested and fail-closed, with a short documentation and hardening cleanup list.

## Key findings

- **Medium/confirmed — the audit-logging design lists only two deployment profiles.** [audit-logging.md](../../design/audit-logging.md#L121) says `deployment_profile` is `protected` or `development`, while [deployment.rs](../../crates/iron-vault/src/deployment.rs#L106) emits `container` and [docker-compose.md](../../design/docker-compose.md#L61) requires that value. Cross-cutting documentation defect.
- **Low/confirmed — `ServicePaths.profile` is documented as an owner.** [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L24) describes the field as "Who may own the binary", which is what `owner` means, not what the profile means.
- **Low/confirmed — the unsupported-platform contract promises a development warning that does not exist.** [path_metadata.rs](../../crates/iron-vault/src/path_metadata.rs#L50) says Protected deployments treat `Unsupported` as unsafe and development as a warning, but [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L91) has no profile branch and refuses every profile; `serve` is Linux-only, so the development behaviour is unreachable.
- **Low/confirmed — the handoff refuses a 0700 file that the design's wording allows.** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L591) allows only bits within `0600`, so owner-execute is `ModeTooOpen`, while [docker-compose.md](../../design/docker-compose.md#L458) describes the rule as "no group or other permission bits", which `0700` satisfies.
- **Low/confirmed — the handoff re-checks the open file but not that it is the walked file.** [unlock_handoff.rs](../../crates/iron-vault/src/unlock_handoff.rs#L105) rebuilds the chain from the walked ancestors and the opened leaf's metadata, but never compares its `FileId` to the walked leaf; [admin_file.rs](../../crates/iron-vault/src/admin_file.rs#L108) does, and [docker-compose.md](../../design/docker-compose.md#L459) says the handoff is checked "as `admin_file::read` does". A swap between two rule-compliant files is accepted; only root can change the handoff directory, so the impact is low.
- **Low/confirmed — owner and group names are plumbed but never resolved.** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L93) and [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L140) use `owner_name`/`group_name`, but [path_metadata/linux.rs](../../crates/iron-vault/src/path_metadata/linux.rs#L47) and [unlock_handoff.rs](../../crates/iron-vault/src/unlock_handoff.rs#L161) always set them to `None`; production warnings always fall back to the uid and the name-aware branches are test-only.
- **Low/confirmed — the symlink depth limit is declared twice.** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L34) and [path_metadata.rs](../../crates/iron-vault/src/path_metadata.rs#L24) both define 40 with subtly different counting rules; a change to one silently contradicts the other.
- **Low/confirmed — `trusted_path` depends on `deployment`, and `ServicePaths` is owned by the report module.** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L25) imports the profile and service-account name, while [deployment.rs](../../crates/iron-vault/src/deployment.rs#L387) has an inherent impl on `ServicePaths`, which is defined in [trusted_path_report.rs](../../crates/iron-vault/src/trusted_path_report.rs#L23). The rule layer and the adapter layer form a module cycle.
- **Low/confirmed — the caution documentation says only the protected profile has cautions.** [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L454) says "only the protected profile's binary has cautions", but [trusted_path.rs](../../crates/iron-vault/src/trusted_path.rs#L643) cautions in every service-account install, Container included, as [trusted_path/tests.rs](../../crates/iron-vault/src/trusted_path/tests.rs#L1120) asserts.
- **Low/confirmed — a service account mapped to uid 0 is accepted.** [deployment.rs](../../crates/iron-vault/src/deployment.rs#L342) returns `ExpectedOwner { uid }` for any account named `iron-vault`; a manual install whose `/etc/passwd` maps that name to root makes `require_service_account` pass for root. The `.deb` postinst refuses such an account ([linux-package.md](../../design/linux-package.md#L155)), but the binary has no equivalent guard.

## Remediation

[Detailed remediation guide](iron-vault-17-deployment-platform-remediation.md)
