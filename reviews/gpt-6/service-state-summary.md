# Service-state review summary

Baseline `9c32432cc1203f02f510502f6be3305126d62264`, 2026-11-30. Assigned scope is the service-state portion of `iron-vault`, not the entire crate. Source/design/manual diff from the previously reviewed `05a89b29` is empty.

The strongest finding is cancellation releasing `add_credential` serialization while its blocking write continues. Approver settlement and several administrative audit outcomes also depend on cancellable callers. Token publication can use a stale pre-write clock value. These are implementation defects, not evidence of malicious intent. Detailed repairs: [guide](service-state-remediation.md).

The detached-settler teardown issue is already documented and primarily affects embedding/tests; it is not presented as a newly found production vulnerability.

Verification supplied by parent: 3,501 passed, 0 failed, 22 ignored; source unchanged between initial `d4ac6625` and `05a89b29`. No builds/tests run by this assignment. Coverage and numeric aggregation are being completed from actual remaining file reads.
