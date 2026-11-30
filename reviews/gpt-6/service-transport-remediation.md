# Service/transport remediation

## Preservation

No confirmed defect in modules linked here. Preserve explicit typed boundaries, no ambient proxy/trust, redacted diagnostics, checked socket ownership, and bounded streaming. Add focused regressions when changing these invariants; do not replace security-specific duplication with a general abstraction merely for fewer lines. Static review is not proof of absence of vulnerabilities.

## Boundary

**Cross-review clarification, high confidence:** production does not mix separately selected route/slot/credential arguments. `pipeline.rs:407-429` selects the route from `authorized.route()` in the same snapshot, then derives the record from that route (`:514-531`). `:294-310` and `:541-559` use the admitted route for resolution, assembly and final check. `Admitted` fields are private. `proxy_handler.rs:166-184` selects the client by prepared route in the same snapshot; `upstream/client.rs:357-365` consumes a CheckedRequest. The policy API concern is future adapter misuse, not a demonstrated caller exploit. Retain these invariants and add a cross-route misuse regression in policy if tightening that API.

Connection-budget reload concern was checked and rejected: `service_context/serving.rs:116-124` keeps the same server for unchanged limits and closes all connections before replacing it for new limits. No finding against request_server.

## Response metadata

**ST-01, medium severity, high confidence (static):** `content_coding/decisions.rs:173-188` adds `Vary: Accept-Encoding` only when emitting a compressed representation. `proxy_handler/relay.rs:83-89` can emit identity for one request and gzip for another at the same URI, independently of upstream negotiation (which always receives the adapter constant). A cacheable identity response from an upstream without Vary can therefore be reused for a client that excludes identity. Minimal repair: append Vary for every response whose encoding choice depends on the request, including identity, retaining existing Vary and wildcard semantics. Validate both identity-first and gzip-first cache sequences; update the inline assertion at `decisions.rs:323` that currently requires absent Vary. Normative intent: product specification §11 requires encoding and metadata to match the emitted representation and caller compatibility. No credential disclosure or malicious intent established.
