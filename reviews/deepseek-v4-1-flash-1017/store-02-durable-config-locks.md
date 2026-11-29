# S2 — Durable I/O, config dir, state files and locks

- Crate: `iron-vault-store`
- Review unit: `StoreFs` seam; durable replace, remove and bounded read; state and config file names; state generation; directory and owner locks; stale-temp sweeps; store-owned file list; fault filesystem and test fixtures
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer (S2)`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The unit is the store context's infrastructure layer: capability types (`StateDirLock`, `ConfigDirLock`) make a write without the lock unrepresentable, closed name enums and validated names keep paths inside their directory, and no storage model leaks to another context. |
| Fit for purpose | 4/5 | The specified durable-write order, fail-closed non-Unix handling, bounded reads, symlink/FIFO refusal, sweeps and lock rules are implemented and exercised at every fault and crash point; one test does not build off Unix and one security branch is untested. |
| Parsimony | 5/5 | Every type and helper earns its place: one shared durable body for both directories, one temp-name function, one lock helper and one store-owned list; the config-specific error enums are the design's explicit choice, not speculative abstraction. |
| DRY | 4/5 | The durable bodies, `temp_name`, `lock_file` and `WriteStep` are shared, but the `FsOp → WriteStep` mapping is copied into both fault-test modules, and the store-owned concept is split between `store_owned.rs` and two temp-name call sites. |
| Performance/security | 4/5 | Excellent on the supported platform: exclusive `0600` temp files, `O_NOFOLLOW` plus `O_NONBLOCK`, post-open inode recheck, reads bounded before allocation, non-blocking locks with `O_CLOEXEC`, and no secret or file content in any error; the non-Unix read fallback still follows a swapped symlink and that branch has no test. |
| Documentation | 4/5 | Module docs, diagrams, error texts and design links are unusually precise and match the code; `store_owned` calls itself the single store-owned list although it excludes the temp names `reset.md` counts as store-owned, and the owner-lock file's doc omits `reset` and `init`. |
| Design intent | 4/5 | Spec §13's temp-fsync-rename-fsync rule, the config-approval transaction, the recovery rows and the lock rules are followed exactly; the shared config-file removal array orders the active config before the pending one, while `reset.md` specifies the reverse. |

**Module overall:** 4.3/5 (mean of the seven axes).

## Assessment

S2 is the storage boundary's plumbing: the `StoreFs` seam, the durable replace/remove/read bodies, the state and config directory names and locks, the stale-temp sweeps, the owner-lock file and the shared store-owned list. Its strongest property is that the durability discipline is written once and proved. `replace_in` creates an exclusive `0600` temp, writes it, fsyncs it, renames it and fsyncs the directory; a failure before the rename removes the temp and leaves the destination whole; a platform without directory fsync fails before touching anything. `FaultFs` models a visible and a durable view, and the tests cut power at every call, fail every step, keep arbitrary subsets of the two publish renames, and assert the old-or-new and mixed-pair invariants. Reads are bounded before allocation and refuse symlinks, FIFOs and devices, with a post-open inode check. Locks are non-blocking, `0600`, `O_NOFOLLOW`, `O_CLOEXEC` and fail closed on non-regular entries, so a crash leaves no stale lock. The weaknesses are small: one Unix-only test lacks `cfg(unix)`, the shared config removal array disagrees with `reset.md`, the non-Unix read path keeps the documented inode fallback, and the fault tests copy one mapping. Overall this is strong, well-documented infrastructure that earns its abstractions.

## Key findings

- **Low/confirmed — The shared config-file removal order contradicts `reset.md`.** `CONFIG_FILES` removes `config.toml` before `config.toml.pending` ([store_owned.rs](../../crates/iron-vault-store/src/store_owned.rs#L57)), while [reset.md](../../design/reset.md#L277) specifies pending then active (and [vault-initialization.md](../../design/vault-initialization.md#L353) specifies active then pending); [reset/tests.rs](../../crates/iron-vault-store/src/reset/tests.rs#L158) pins the code's order, so the two design documents and the code cannot all be right.
- **Low/confirmed — The non-Unix read path can follow a symlink swapped in after the check.** `open_options` sets `O_NOFOLLOW` only on Unix ([store_fs.rs](../../crates/iron-vault-store/src/store_fs.rs#L144)), and the non-Unix `same_inode` always returns true ([store_fs.rs](../../crates/iron-vault-store/src/store_fs.rs#L194)), so a regular file replaced by a symlink between the `lstat` and the open is opened and read; the tested swap case only exercises the Unix `ELOOP` path ([store_fs.rs](../../crates/iron-vault-store/src/store_fs.rs#L280)).
- **Low/confirmed — One symlink test is not gated to Unix.** `a_directory_and_a_dangling_symlink_count_as_present` calls `std::os::unix::fs::symlink` without `#[cfg(unix)]` ([owner_lock/tests.rs](../../crates/iron-vault-store/src/owner_lock/tests.rs#L29)), so the store's test suite does not compile on a non-Unix target even though the crate carries `cfg(not(unix))` implementations.
- **Low/confirmed — The `FsOp → WriteStep` mapping is duplicated.** `write_step` is copied verbatim into [durable_faults.rs](../../crates/iron-vault-store/src/durable_faults.rs#L61) and [config_dir_faults.rs](../../crates/iron-vault-store/src/config_dir_faults.rs#L86); a new durable step would need the same edit twice, and the `unreachable!` arms are only as good as their upkeep.
- **Low/confirmed — `store_owned.rs` presents itself as the whole store-owned list but excludes temp names.** Its module doc says "every name the store writes" and its helper returns true only for `StateFileName` values ([store_owned.rs](../../crates/iron-vault-store/src/store_owned.rs#L2), [store_owned.rs](../../crates/iron-vault-store/src/store_owned.rs#L76)), while [reset.md](../../design/reset.md#L251) counts each `.<name>.tmp` as store-owned; `reset` therefore re-derives temp membership and `initialization` applies its own any-temp rule, and the owner-lock file's own doc omits that `reset` writes it and `init` removes it ([state_file_name.rs](../../crates/iron-vault-store/src/state_file_name.rs#L146) versus [owner_lock.rs](../../crates/iron-vault-store/src/owner_lock.rs#L5)).

## Remediation

[Detailed remediation guide](store-02-durable-config-locks-remediation.md)
