# `iron-vault-tpm-protocol` — crate report

- Crate: `iron-vault-tpm-protocol`
- Review unit: T1 — the whole crate: framing, `IVTQ`/`IVTR` messages, `IVTK` key blob, TPM approval PIN and authorization value
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`crate synthesizer`)
- Module report: [T1](tpm-protocol-01-protocol.md)

## 1. Crate role and shared-kernel boundary

`iron-vault-tpm-protocol` is the shared kernel between the service (`iron-vault`) and the stateless TPM signing helper
(`iron-vault-tpm-signer`). It owns the length-prefixed frame, the `IVTQ` request (`Create`, `Sign`) and `IVTR` response,
the `IVTK` key blob binding a created key to its approver, and the approval PIN with the BLAKE2b-256 authorization value
derived from it. Both binaries produce and parse these bytes through the same `wire::Reader`, `put_key`/`read_key` and
framing helpers, which is what keeps the store's encoders and the helper's decoder in step. The crate
has no TPM dependency and no other workspace dependency: its only runtime crates are `blake2`, `subtle`, `thiserror`
and `zeroize`, so the serving process never links `tss-esapi`, never opens the TPM and never sees another context's
storage model.

The boundary is clean in both directions. There is no store envelope, signing transaction, socket or clock logic here,
and the sole I/O is `read_frame` over an `io::Read`. The one qualification is where the shared language stops: the three
signable payload formats (`IVAP`, `IVPP`, `IVMA`) are defined in the store and re-listed in the signer rather than in
this crate (T1-03), so the frame, blob and PIN are shared but the messages the helper will sign are not. No leakage in
the other direction was found.

## 2. Module scores

| Unit | Report | DDD | Fit | Parsimony | DRY | Perf/Sec | Docs | Design | Overall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| T1 Whole crate — framing, messages, key blob, PIN and authorization value | [tpm-protocol-01](tpm-protocol-01-protocol.md) | 5 | 4 | 5 | 4 | 4 | 4 | 5 | 4.4 |

T1's overall is the mean of its seven axes: `31/7 = 4.43`, published as 4.4. The unit covers all six source modules —
`frame.rs`, `wire.rs`, `request.rs`, `response.rs`, `blob.rs` and `pin.rs` — and the tests in `tests.rs`; the crate has
no other review unit, so there are no further rows.

## 3. Crate aggregate

With a single unit, every crate axis mean is that unit's axis score, and the crate aggregate is identical to T1's
published scores rather than merely equal after averaging:

| Axis | T1 | Sum | Mean |
|---|---:|---:|---:|
| DDD architecture | 5 | 5 | **5.00** |
| Fit for purpose | 4 | 4 | **4.00** |
| Parsimony | 5 | 5 | **5.00** |
| DRY | 4 | 4 | **4.00** |
| Performance/security | 4 | 4 | **4.00** |
| Documentation | 4 | 4 | **4.00** |
| Design intent | 5 | 5 | **5.00** |

```text
axis sum           = 5 + 4 + 5 + 4 + 4 + 4 + 5 = 31
crate overall      = 31 / 7 = 4.4286  -> 4.43 (4.4 to one decimal)
mean of units      = 4.4 (the single unit), the same value
```

**Crate overall: 4.4/5 (4.43 exact).** DDD architecture and Design intent are the strengths at 5; Fit, DRY,
Performance/security and Documentation sit at 4; no axis falls below 4. The main drags are boundary tests that do not
pin the inclusive limits and documentation that overstates two guarantees, not defects in the formats themselves.

## 4. Key findings and the cross-crate issue

Each finding ends with the action taken in epic EP-51. A commit is the last commit of that ticket on `main`, and the ticket's other commits come just before it.

The crate has no high- or critical-severity finding. All five findings are low and confirmed.

1. **Low/confirmed — `TpmApprovalPin::new` can build a PIN that enrollment would reject (T1-01).**
   [`pin.rs:60`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L60) skips the `MIN_PIN_SCALARS` check that
   [`answered`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L68) and
   [`from_entries`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L76) enforce. Every current prompt path goes through a
   checked constructor, so no live path reaches the TPM with a too-short PIN; the type itself still permits one.

   **Action:** Won't Fix.
2. **Low/confirmed — `TpmKeyBlob::encode` grows the full buffer before applying the 4096-byte limit (T1-02).**
   [`blob.rs:49`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L49) appends every part and checks at
   [`blob.rs:54`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L54), while `decode` checks first at
   [`blob.rs:62`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L62). Current callers pass bounded parts, but the
   public constructor allows a large allocation before refusal.

   **Action:** Won't Fix.
3. **Low/confirmed — the shared crate does not own the three signable message formats (T1-03, cross-cutting).**
   The store defines `IVAP` at [`encoding.rs:21`](../../crates/iron-vault-store/src/approval/encoding.rs#L21) and
   `IVPP`/`IVMA` at [`proof_payload.rs:25`](../../crates/iron-vault-store/src/approval/proof_payload.rs#L25) and
   [`proof_payload.rs:29`](../../crates/iron-vault-store/src/approval/proof_payload.rs#L29), while the signer re-lists
   all three magics, versions and lengths in [`message.rs:12`](../../crates/iron-vault-tpm-signer/src/message.rs#L12).
   This crate exports only the key, signature and approver lengths ([`lib.rs:39`](../../crates/iron-vault-tpm-protocol/src/lib.rs#L39)).

   **Action:** Won't Fix.
4. **Low/confirmed — the limit boundaries and the response-side over-limit are untested (T1-04).**
   [`tests.rs:97`](../../crates/iron-vault-tpm-protocol/src/tests.rs#L97) and
   [`tests.rs:182`](../../crates/iron-vault-tpm-protocol/src/tests.rs#L182) test only limit + 1; no test accepts exactly
   `MAX_FRAME_LEN` or `MAX_TPM_KEY_BLOB_LEN`, refuses an oversized `Response::Created`, or sweeps blob truncation, so an
   off-by-one turning either `<=` into `<` would pass.

   **Action:** Won't Fix.
5. **Low/confirmed — two doc statements are more absolute than the code (T1-05).**
   [`lib.rs:61`](../../crates/iron-vault-tpm-protocol/src/lib.rs#L61) says "nothing past the length was read", true for
   `read_frame` but not for `TpmKeyBlob::decode`, which receives an already-read slice
   ([`blob.rs:61`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L61)); and
   [`frame.rs:12`](../../crates/iron-vault-tpm-protocol/src/frame.rs#L12) says a sign request "needs about 1 KiB",
   although its key parts may approach the 4096-byte blob limit.

   **Action:** Fixed (K-502 `efa6f6a3`).

**Preservation — secret handling must not be weakened.** The hidden `Debug` impls
([`pin.rs:88`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L88),
[`pin.rs:125`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L125)), the absence of `Display`/`Serialize`, the
constant-time PIN comparison ([`pin.rs:77`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L77)) and the zeroizing
buffers ([`frame.rs:18`](../../crates/iron-vault-tpm-protocol/src/frame.rs#L18),
[`pin.rs:101`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L101)) are the crate's main safety properties.

### The cross-crate issue (T1-03)

This is the crate's only finding that crosses a boundary, and it is a DRY problem rather than a live vulnerability.
The store's encoders and the signer's `SIGNABLE` table are independent copies of the three `(magic, version, length)`
rules, so the two sides agree only because both were written from the same design. Drift is fail-closed today — a
payload change that misses the signer makes the helper refuse the request — but a widened signer entry would enlarge
the signing oracle the design deliberately limits
([`tpm-approval-signer.md:199`](../../design/tpm-approval-signer.md#L199),
[`tpm-approval-signer.md:233`](../../design/tpm-approval-signer.md#L233)). This crate is the only place both binaries
can share the table, because the signer must not depend on the store. The smallest fix is to move the three triples, or
a `MessageKind` classifier, into `iron-vault-tpm-protocol`; the store then builds its payloads from the constants and
the signer's `is_signable` uses the classifier, keeping the exact-length and exact-version checks. The full sequence is
in the [T1-03 remediation step](tpm-protocol-01-protocol-remediation.md#t1-03--the-signable-message-table-is-duplicated-outside-the-shared-crate-cross-cutting).

Recorded by T2 rather than T1: `TpmAuthValue` derives `Clone`
([`pin.rs:100`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L100)) although the secret-handling rules require no
`Clone` ([`secret-handling.md:15`](../../design/secret-handling.md#L15)), and neither TPM secret type appears in the
inventory ([`secret-handling.md:23`](../../design/secret-handling.md#L23)); that observation is owned by the
[T2-04 guide](tpm-signer-01-signer-remediation.md#t2-04--record-the-tpm-pin-and-authorization-value-in-the-secret-handling-inventory-cross-cutting).

**Action:** Fixed (K-501 `32fd8ed4`).

## 5. Assessment

`iron-vault-tpm-protocol` is the workspace's TPM shared kernel: the framed `IVTQ`/`IVTR` exchange, the `IVTK` key blob,
and the approval PIN with its BLAKE2b-256 authorization value. Both binaries decode those bytes through the same
reader, key and framing helpers, so neither the store nor the signer reimplements a length prefix, and the service
never links the TPM library. The discipline is strong for a crate this size: magic and version are checked before any
field, every length prefix is compared with the bytes remaining before a copy, trailing bytes and unknown operations or
statuses are refused, and both size limits are checked before a read or a parse. Secret handling is the best part —
hidden `Debug` for the PIN and authorization value, no `Display` or `Serialize`, a constant-time comparison of the two
PIN entries, and zeroized frame, PIN and hashing buffers — and the 19 tests, clippy and rustfmt are clean. The
weaknesses are small and local: `TpmApprovalPin::new` can bypass the minimum-length rule, `TpmKeyBlob::encode` builds
before checking its limit, the signable-message table lives outside the crate, the inclusive limits are untested, and
two doc statements promise slightly more than the code does. No wire-reachable bypass, disclosure, unbounded allocation
or hostile-input panic was found. The crate should be trusted as the shared language; moving the message table in is the
highest-value fix.

## 6. Project context

This crate report is folded into the [project report](01-project-report.md). The single unit's evidence, smallest fixes,
acceptance checks and preservation checks are in the [T1 remediation
guide](tpm-protocol-01-protocol-remediation.md); T2's cross-cutting secret-inventory item is in the [T2
guide](tpm-signer-01-signer-remediation.md).
