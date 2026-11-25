# Known issues

Issues found in review that are not yet fixed. Each entry says what can happen, when, and what limits it.

## A detached config check can outlive a dropped service context

A config check or approval that is in flight runs in a spawned task (`check_and_settle_detached` in
`crates/iron-vault/src/service_context.rs`) that owns its own `Arc` of the service locks, so the check always settles even
if its caller's future is dropped. If that task reaches `enter_ready` after the last `Arc<ServiceContext>` is gone, it
calls `serve` or `serve_writing_through` on the `SnapshotHolder`, which installs a new `VaultWriter` and the vault identity
it holds. `Drop for ServiceContext` had already withdrawn the holder's epoch, so this reinstalls them. The writer and the
identity then stay alive until the request listeners' accept task is next polled, which goes against the rule in
[secret handling](secret-handling.md) that the identity never outlives the service.

This is narrow. An operation must be in flight, its caller future must be dropped, and every other `Arc<ServiceContext>`
must be gone. In production, dropping the last context means the process is exiting, so the window does not occur. It
could matter in a test, or in a future embedding that drops the context without exiting. The fix is not made yet; the
likely direction is for `enter_ready` to check that the context is still live before it installs the writer.
