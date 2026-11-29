# P1 — Config and value objects

- Crate: `iron-vault-policy`
- Review unit: `Configuration parsing, cross-section validation and value objects (config, validated, config_path, name, account_name, caller, listener, origin, host, port, method, path_pattern, route, route_prefix, slot, slot_format, slot_value, bound_credential, credential_kind, confirmation, limits, log_destination, reminder_interval, display, escape, test fixtures and policy integration tests)`
- Baseline: `05a89b29a896ca8942fdcc8fcaeb224edee26b12`
- Reviewer: deepseek-v4-1-flash-1017 (`module reviewer`)

## Scores

| Axis | Score | Rationale |
|---|---:|---|
| DDD architecture | 5/5 | The crate is genuinely pure: config parsing takes bytes, every public value object has private fields with a fallible constructor or `Deserialize` impl, and nothing here performs I/O or reaches into another context's storage model. |
| Fit for purpose | 4/5 | The specified checks are implemented and well tested, but `ValidatedConfig` does not compare listener endpoints, so an approved config can name one Unix socket twice and silently lose a listener at runtime. |
| Parsimony | 5/5 | Every type earns its place; `BTreeMap` is used where order matters, the raw deserialization structs are private, and the only dependency additions are the parsers and value types the crate actually needs. |
| DRY | 4/5 | The RFC 3986 unreserved set is hand-written twice (`escape::is_unreserved` and `slot::is_forbidden_query_char`); the duplicated header/format constants are pinned by equality tests, but the two character sets are not. |
| Performance/security | 5/5 | No production `unwrap`/`expect`/`panic!`, no I/O, bounded matching and escaping, JSON log records that escape control characters, and no config value reaches a caller; I found no material performance or security hazard in the reviewed scope. |
| Documentation | 4/5 | The book, module docs and error messages are unusually precise, but the man page omits several implemented rules and its test overstates its coverage; the glossary has no `Configuration` entry. |
| Design intent | 4/5 | The module follows spec §6/§9/§12 and implementation spec §1 closely; the duplicate-endpoint gap contradicts the glossary's "listeners cannot conflict" claim, and a few reference statements are broader than the code. |

**Module overall:** 4.4/5 (mean of the seven axes).

## Assessment

P1 is the pure configuration edge of `iron-vault-policy`: TOML parsing with schema and location-aware errors, the cross-section checks that make a config trustworthy, and the value objects used by listeners, callers, routes, slots, names, paths and limits. The module is strong. Every public value object has private fields and a fallible constructor or `Deserialize` impl that enforces its rule; `ParsedConfig` parses bytes, keeps sections in `BTreeMap`s and refuses unknown keys at every level; `ValidatedConfig` runs a fixed list of cross-section checks and reports every failure deterministically. The tests are unusually thorough: hostile TOML, bidi and control escaping, non-UTF-8 input, every value-object edge, the pairwise prefix matcher against a reference implementation, and the spec, reference, Compose and man-page examples.

The weaknesses are localized. `ValidatedConfig` does not compare listener endpoints, so an approved config can name one Unix socket path twice; the second bind removes the first live socket, leaving one listener silently unreachable. The man page omits several implemented route rules and its test only checks names, not those rules. A few documentation statements are broader than the code. Overall this is a well-designed, security-conscious module; the endpoint check is the one change worth making before further hardening.

## Key findings

- **Medium/confirmed — Duplicate listener endpoints pass `ValidatedConfig`.** The `CHECKS` list has no endpoint comparison ([validated.rs](../../crates/iron-vault-policy/src/validated.rs#L186)), so two listeners may name the same [Unix socket or TCP address](../../crates/iron-vault-policy/src/listener.rs#L52); `RequestListeners::rebuild` then opens each ([request_listeners.rs](../../crates/iron-vault/src/request_listeners.rs#L222)), and `remove_stale` removes any service-owned socket at the path, including a live one ([socket_file.rs](../../crates/iron-vault/src/socket_file.rs#L201)), so the second listener unlinks the first's listening socket while the TCP case merely fails and is left out. This contradicts the glossary's "listeners ... cannot conflict" ([glossary.md](../../design/glossary.md#L337)).
- **Low/confirmed — The RFC 3986 unreserved set is defined twice.** [escape.rs](../../crates/iron-vault-policy/src/escape.rs#L13) and [slot.rs](../../crates/iron-vault-policy/src/slot.rs#L144) hard-code the same character set; path parsing uses one and `QueryParamName` uses the other, so a future edit can make a query name disagree with a path segment.
- **Low/confirmed — The man page omits implemented route and logging rules.** It says methods are "without repeats" but not that the list must be non-empty ([iron-vault-config.5](../../packaging/linux/man/iron-vault-config.5#L171), [route.rs](../../crates/iron-vault-policy/src/route.rs#L60)); it omits the duplicate-pattern rule ([iron-vault-config.5](../../packaging/linux/man/iron-vault-config.5#L176), [path_pattern.rs](../../crates/iron-vault-policy/src/path_pattern.rs#L240)); it omits the non-empty query name ([iron-vault-config.5](../../packaging/linux/man/iron-vault-config.5#L163), [slot.rs](../../crates/iron-vault-policy/src/slot.rs#L88)); and it omits that log destinations reject control characters ([iron-vault-config.5](../../packaging/linux/man/iron-vault-config.5#L245), [log_destination.rs](../../crates/iron-vault-policy/src/log_destination.rs#L95)).
- **Low/confirmed — `config_man_page` claims more coverage than it has.** The test says it checks every key and value ([config_man_page.rs](../../crates/iron-vault-policy/tests/policy/config_man_page.rs#L75)), but its probes ([config_man_page.rs](../../crates/iron-vault-policy/tests/policy/config_man_page.rs#L17)) never surface `basic` ([slot.rs](../../crates/iron-vault-policy/src/slot.rs#L218)), `stdout` ([log_destination.rs](../../crates/iron-vault-policy/src/log_destination.rs#L95)), `touch` ([confirmation.rs](../../crates/iron-vault-policy/src/confirmation.rs#L37)) or the method tokens ([method.rs](../../crates/iron-vault-policy/src/method.rs#L54)), so deleting them from the page would not fail the test.
- **Low/confirmed — The glossary has no `Configuration` entry and overstates `Validated config`.** It defines config approval, check, digest, directory and schema version ([glossary.md](../../design/glossary.md#L83)) but not "configuration", a term the specification uses as a domain concept ([iron-vault-specification.md](../../design/iron-vault-specification.md#L252)); its `Validated config` row says listeners cannot conflict ([glossary.md](../../design/glossary.md#L337)), which the duplicate-endpoint gap contradicts.

## Remediation

[Detailed remediation guide](policy-01-config-and-value-objects-remediation.md)
