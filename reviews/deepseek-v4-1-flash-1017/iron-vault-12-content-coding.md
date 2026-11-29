# A12 — Content coding

- Crate: `iron-vault`
- Review unit: `crates/iron-vault/src/content_coding.rs` and `crates/iron-vault/src/content_coding/{br,budget,decisions,encoder,gzip,tests}.rs`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (opencode)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 4/5 | A cohesive response adapter in the binary: `ContentCoding`, `DecompressionBudget` and `ResponseDecoder` match the glossary, and the budget uses policy's `Limits` without reaching into another context; no I/O and no storage model leaks. |
| Fit for purpose | 4/5 | Streaming gzip/deflate/br decoding, per-piece budgeting, re-encoding and header rewriting are complete and correct at the edges; a transformed `206` keeps a stale `Content-Range` and two cache-metadata edge cases remain. |
| Parsimony | 5/5 | Every item is used; the `Engine` trait is earned by gzip owning `Inflate`, the 64 KiB buffer is the one bound, and there is no dead code, speculative knob or extra dependency. |
| DRY | 4/5 | `Inflate` is shared by gzip and deflate and the header decisions exist once; the gzip and brotli liveness matches are duplicated, as are small test helpers. |
| Performance/security | 4/5 | Pieces are bounded, the budget is checked before scrubbing and sending, buffers and windows are wiped, and no body byte reaches an error or `Debug`; the ratio is credited per fed chunk rather than per consumed byte, and a brotli window is up to 16 MiB per response. |
| Documentation | 4/5 | The module documentation is unusually precise and correctly qualified, but one struct comment contradicts `next_piece`, and `design/secret-handling.md` misstates the emitted coding and the bomb measurement. |
| Design intent | 4/5 | Spec §11 and Q-6 are implemented faithfully, including strict codings, no opaque forwarding and header updates; the `Content-Range` and cache-metadata gaps are localized violations of the header/body agreement the design requires. |

**Module overall:** 4.1/5 (mean of the seven axes).

## Assessment

Unit A12 is the response content-coding adapter: streaming gzip, deflate (zlib) and brotli decoders that turn an upstream body into 64 KiB pieces for the scrubber, a per-response size-and-ratio budget, the three pure negotiation decisions, a streaming re-encoder for callers that refuse identity, and the header rewrite that describes the emitted body. It is careful where it matters. The gzip framing parser handles multi-member streams and every optional header field, verifies the header CRC-16 and member CRC-32/ISIZE, and treats trailing bytes as an error; deflate is zlib only; brotli uses strict small-window decoding and wipes its byte buffers; pieces never exceed the bound; the budget is checked before each piece is scrubbed and sent; decode failures are terminal and carry no body byte; and the tests split every byte, cover truncation at every offset, bombs, corruption, raw deflate, trailing data, large-window brotli and abandonment. Weaknesses are localized: a transformed 206 keeps the upstream's `Content-Range`, so the header can describe a body the service did not emit; one doc comment contradicts the decoder's actual repeat-error behaviour; and the design's compressed-response measurements and the cache metadata for identity/304 responses need correction. The module is worth keeping; fix the 206 decision and the documentation.

## Key findings

- **Medium/confirmed — A scrubbed or re-encoded 206 keeps a stale `Content-Range` (A12-01).** [relay.rs](../../crates/iron-vault/src/proxy_handler/relay.rs#L120) refuses only a *coded* `206`, while [rewrite_headers](../../crates/iron-vault/src/content_coding/decisions.rs#L173) removes `Content-Length` and the integrity headers but never `Content-Range`; a route with scrub patterns or a caller refusing identity changes the body's length under a `206 ... bytes a-b/c` header, contrary to [spec §11](../../design/iron-vault-specification.md#L605)'s rule that length headers match the emitted body.
- **Low/confirmed — The `ResponseDecoder` doc promises a repeated error that `next_piece` does not return (A12-02).** [content_coding.rs](../../crates/iron-vault/src/content_coding.rs#L130) says every later `next_piece` repeats the error, but [next_piece](../../crates/iron-vault/src/content_coding.rs#L173) reports it once per fed chunk and the unit's own test shows `Some(Err(Abandoned))` then `None` at [tests.rs](../../crates/iron-vault/src/content_coding/tests.rs#L277); the same wording overstates `Abandoned`, which `finish` reports for a fully pulled chunk that was not drained to `None`.
- **Low/confirmed — `design/secret-handling.md` misstates the emitted coding and the bomb measurement (A12-03).** [secret-handling.md](../../design/secret-handling.md#L207) says a caller refusing identity "gets gzip", but [choose_emitted](../../crates/iron-vault/src/content_coding/decisions.rs#L71) honours br and deflate too; [secret-handling.md](../../design/secret-handling.md#L220) says the bomb test receives "exactly the 1 MiB the ratio floor allows, in sixteen 64 KiB chunks", while [the relay's `Stages`](../../crates/iron-vault/src/proxy_handler/relay.rs#L294) credits the whole upstream chunk at its first piece, so the 17 KB compressed bomb allows about 1.7 MB decoded, and the test only asserts `< 2 MiB` at [proxy_coding_stream.rs](../../crates/iron-vault/tests/proxy/proxy_coding_stream.rs#L450).
- **Low/likely — A 304's rewritten `Content-Encoding` can contradict the caller's cached body (A12-04).** [relay.rs](../../crates/iron-vault/src/proxy_handler/relay.rs#L89) rewrites the headers even for a `304` ([request_server.rs](../../crates/iron-vault/src/request_server.rs#L323)), choosing the coding from the *current* request ([decisions.rs](../../crates/iron-vault/src/content_coding/decisions.rs#L177)); if the caller's `Accept-Encoding` changed since the cached response was filled, the `304` updates the stored `Content-Encoding` to a coding the stored body does not have.
- **Low/likely — Identity responses omit `Vary: Accept-Encoding` (A12-05).** [decisions.rs](../../crates/iron-vault/src/content_coding/decisions.rs#L186) adds `Vary` only when recompressing, yet the emitted coding also depended on `Accept-Encoding` when identity was chosen; the test at [decisions.rs](../../crates/iron-vault/src/content_coding/decisions.rs#L323) pins the absence, so a shared cache could serve identity to a caller who refused it.

## Remediation

[Detailed remediation guide](iron-vault-12-content-coding-remediation.md)
