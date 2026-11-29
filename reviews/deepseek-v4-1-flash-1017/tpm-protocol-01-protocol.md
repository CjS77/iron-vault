# T1 — iron-vault-tpm-protocol

- Crate: `iron-vault-tpm-protocol`
- Review unit: T1 — the whole crate: framing, `IVTQ`/`IVTR` messages, `IVTK` key blob, TPM approval PIN and authorization value
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`opencode`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | A small shared kernel with no dependency on the store, signer or TPM; its vocabulary and `TpmApprovalPin`/`TpmAuthValue` boundary match the glossary and the design. |
| Fit for purpose | 4/5 | Every format encodes and decodes with one spelling and the specified limits, but exact limit boundaries and the response-side over-limit case are untested, and a public constructor bypasses the PIN rules. |
| Parsimony | 5/5 | Six short modules, no speculative abstraction, and every public item is used by the store, the signer or the service. |
| DRY | 4/5 | `Reader`, `put_key`/`read_key` and `framed` are shared inside the crate, but the three signable-payload constants live only in the store and the signer, and the two limit checks are separate copies. |
| Performance/security | 4/5 | No wire-reachable allocation amplification, panic or secret disclosure; `TpmKeyBlob::encode` builds before checking its limit and `TpmApprovalPin::new` skips the minimum-length rule. |
| Documentation | 4/5 | Module docs closely describe the formats and the design; the `TooLarge` guarantee is imprecise for blobs and the frame-size comment understates a maximal request. |
| Design intent | 5/5 | Frame layout, field order, magic and version values, limits, PIN rules and the BLAKE2b-256 persona derivation all match `design/tpm-approval-signer.md`. |

**Module overall:** 4.4/5 (mean of the seven axes).

## Assessment

The crate is the shared kernel between the service and the stateless TPM signing helper: the length-prefixed frame, the `IVTQ`/`IVTR` messages, the `IVTK` key blob, and the PIN-to-authorization-value derivation. Its design is tight and closely matched to `design/tpm-approval-signer.md`: magic and version are checked before any field, every length prefix is checked against the bytes remaining before a copy, trailing bytes and unknown operations or statuses are refused, and the frame and blob limits are checked before a read or a parse. Secret handling is careful: `TpmApprovalPin` and `TpmAuthValue` have hand-written `Debug` that hides their contents, neither exposes `Display` or `Serialize`, the two PIN entries are compared with `subtle`, and the frame body, PIN and value buffers are zeroized, including the BLAKE2b state through the workspace's `zeroize` feature. The shared `put_key`/`read_key` and `Reader` mean both binaries decode the same bytes with the same code; all 19 tests pass and clippy and rustfmt are clean. The weaknesses are small: `TpmApprovalPin::new` is public and skips the PIN rules, `TpmKeyBlob::encode` builds before checking its limit, the signable-message table is duplicated outside this crate, and the limit boundaries are untested. No wire-reachable bypass, secret disclosure, unbounded allocation or panic on hostile input was found.

## Key findings

- **Low/confirmed — `TpmApprovalPin::new` can build a PIN that enrollment would reject.** [`pin.rs:60`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L60) skips the `MIN_PIN_SCALARS` check that [`answered`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L68) and [`from_entries`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L76) enforce; every current service caller uses a checked constructor, so no live path reaches the TPM with a too-short PIN.
- **Low/confirmed — `TpmKeyBlob::encode` grows the full buffer before applying the 4096-byte limit.** [`blob.rs:49`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L49) appends all key parts, then checks the length at [`blob.rs:54`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L54); `decode` validates first, and current callers pass only bounded parts, but the public constructor permits a large allocation before refusal.
- **Low/confirmed — the shared crate does not own the three signable message formats (cross-cutting).** The store defines `IVAP` at [`encoding.rs:21`](../../crates/iron-vault-store/src/approval/encoding.rs#L21) and `IVPP`/`IVMA` at [`proof_payload.rs:25`](../../crates/iron-vault-store/src/approval/proof_payload.rs#L25), while the signer re-lists all three in [`message.rs:12`](../../crates/iron-vault-tpm-signer/src/message.rs#L12); drift is fail-closed today, but the "shared language" stops at the payload.
- **Low/confirmed — the limit boundaries and response-side over-limit are untested.** [`tests.rs:97`](../../crates/iron-vault-tpm-protocol/src/tests.rs#L97) and [`tests.rs:182`](../../crates/iron-vault-tpm-protocol/src/tests.rs#L182) test only limit + 1; no test accepts exactly `MAX_FRAME_LEN` or `MAX_TPM_KEY_BLOB_LEN`, refuses an oversized `Response::Created`, or sweeps blob truncation, so an off-by-one in either `<=` would pass.
- **Low/confirmed — two doc statements are more absolute than the code.** [`lib.rs:61`](../../crates/iron-vault-tpm-protocol/src/lib.rs#L61) says "nothing past the length was read", true for `read_frame` but not for `TpmKeyBlob::decode`, which receives a slice the caller already read ([`blob.rs:61`](../../crates/iron-vault-tpm-protocol/src/blob.rs#L61)); [`frame.rs:12`](../../crates/iron-vault-tpm-protocol/src/frame.rs#L12) says a sign request "needs about 1 KiB", although its key parts may approach the 4096-byte blob limit.
- **Preservation/confirmed — secret handling should not be weakened.** The hidden `Debug` impls ([`pin.rs:88`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L88), [`pin.rs:125`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L125)), the absence of `Display`/`Serialize`, the constant-time PIN comparison ([`pin.rs:77`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L77)) and the zeroizing buffers ([`frame.rs:18`](../../crates/iron-vault-tpm-protocol/src/frame.rs#L18), [`pin.rs:101`](../../crates/iron-vault-tpm-protocol/src/pin.rs#L101)) are the crate's main safety properties.

## Remediation

[Detailed remediation guide](tpm-protocol-01-protocol-remediation.md)
