# v1 acceptance index

This index maps each v1 release check in [future spec §1.5](future-specifications.md#15-v1-release-checks) to the
tests and owner runs that show it. It also maps the finer cases in [oauth.md § Release checks](oauth.md#release-checks),
which states how the OAuth design (EP-49) meets §1.5. A check is met for a release only when every case below it is
shown, and the owner runs have recorded results here.

Each table has three columns:

- **Case**: the part of the check the row shows.
- **Shown by**: a test as `path::function`, relative to the repository root, or an owner run. **owner** names the
  ticket that holds the run. **not in this epic** gives the reason the case has no test yet.
- **Runs where**: `cargo test`, or `owner, real provider`.

`crates/iron-vault/tests/service/acceptance_index.rs` fails when a `path::function` here names a file or function that
does not exist, so a renamed test cannot leave this index pointing at nothing.

The end-to-end tests run the service with a test provider and a route upstream on loopback, each under the real host's
name (`oauth2.googleapis.com`, `gmail.googleapis.com`, `id.acme.example`), trusting the fixture's test CA. The
`test-support` hook `UpstreamSettings::with_test_network` makes every client the service builds resolve those names to
the test servers, so the provider definition's endpoints and resource hosts are checked as written.

## 1. Paste-back login for each deployment

> Run paste-back authorization-code/PKCE login through the service for a local, a Compose and a remote deployment.

| Case | Shown by | Runs where |
|---|---|---|
| Google (shipped definition): consent URL, paste-back, code redemption with the service's verifier, account by `id_token` | `crates/iron-vault/tests/credentials/login.rs::google_signs_in_by_its_id_token_and_writes_the_account_record` | `cargo test` |
| GitHub App (shipped definition): account by the userinfo request | `crates/iron-vault/tests/credentials/login.rs::a_github_app_signs_in_by_its_account_request` | `cargo test` |
| An owner-written definition, userinfo style, `client_secret_basic` | `crates/iron-vault/tests/credentials/login.rs::a_written_definition_sends_the_client_credentials_by_basic_authentication` | `cargo test` |
| An owner-written OpenID Connect definition (`id_token` style, `client_secret_basic`) enrolls, logs in and refreshes for its route | `crates/iron-vault/tests/credentials/oauth_route.rs::a_written_openid_definition_with_basic_client_auth_signs_in_and_refreshes_for_its_route` | `cargo test` |
| A provider answer without `scope` grants the requested scopes | `crates/iron-vault/tests/credentials/login.rs::an_answer_without_scope_grants_the_requested_scopes` | `cargo test` |
| A logged-in GitHub App account refreshes through the service's token slots | `crates/iron-vault/tests/credentials/login.rs::a_github_app_account_refreshes_through_the_services_token_slots` | `cargo test` |
| The CLI prints the verified account, the outcome and the granted scopes | `crates/iron-vault/src/cli/client/tests.rs::a_login_prints_the_verified_account_the_outcome_and_the_granted_scopes` | `cargo test` |
| Local deployment: the tests above run the service and its admin socket on the test host | the tests above | `cargo test` |
| Google from a Compose deployment, Internal user type, mail and free/busy through the route | **owner**: K-418 | `owner, real provider` |
| GitHub App with expiring user tokens: login, a forced refresh, a durable rotation, a restart; the callback `http://127.0.0.1:42213/` accepted | **owner**: K-418 | `owner, real provider` |
| Login to a remote deployment | **owner**: K-418 | `owner, real provider` |

## 2. No secret in an admin response or the log

> Prove that the CLI and callers never receive verifier, authorization code, refresh token, or minted access token
> through an admin response.

| Case | Shown by | Runs where |
|---|---|---|
| Every login test that reaches the provider checks that the frames the owner saw and the log hold no code, verifier, access token, refresh token, `id_token`, state or client secret; the GitHub App refresh checks that neither rotated token reaches the log | `crates/iron-vault/tests/credentials/login.rs::google_signs_in_by_its_id_token_and_writes_the_account_record` and every other login test in that file that reaches the provider, through its `assert_no_login_secret`; `crates/iron-vault/tests/credentials/login.rs::a_github_app_account_refreshes_through_the_services_token_slots` | `cargo test` |
| Re-login and revocation exchanges hold no secret | `crates/iron-vault/tests/credentials/login_again.rs::the_same_account_signed_in_again_replaces_the_record_without_presence`, `crates/iron-vault/tests/credentials/revocation.rs::rm_of_an_account_record_revokes_its_grant_after_the_removal` | `cargo test` |
| Enrollment never shows or logs the client secret | `crates/iron-vault/tests/credentials/add/oauth_client.rs::a_shipped_definition_is_shown_then_sealed_with_the_typed_client_and_its_endpoints_as_origins`, `crates/iron-vault/src/audit/vault_events_tests.rs::an_oauth_client_enrollment_records_its_name_and_token_host_only` | `cargo test` |
| A caller's responses and the log hold no refreshed access token, refresh token or client secret | `crates/iron-vault/tests/credentials/oauth_route.rs::concurrent_requests_during_a_refresh_make_one_provider_request`, `crates/iron-vault/tests/credentials/oauth_route.rs::a_stream_of_401s_refreshes_once_and_sends_no_request_twice`, `crates/iron-vault/tests/credentials/oauth_route.rs::a_refused_refresh_answers_503_and_logs_credential_needs_login` | `cargo test` |
| The types that hold a client secret or token hide it from `Debug` and cannot be serialized | `crates/iron-vault/src/secret_types_tests.rs::login_client_debug_hides_the_client_secret`, `crates/iron-vault/src/token_slots/tests.rs::debug_hides_the_tokens`, `crates/iron-vault-kinds/src/oauth_tests.rs::debug_output_holds_no_secret` | `cargo test` |
| The access token, refresh token and client secret are in the record's scrub set | `crates/iron-vault-kinds/src/oauth_tests.rs::scrub_set_holds_every_encoding_of_the_access_token`, `crates/iron-vault-kinds/src/oauth_tests.rs::scrub_set_holds_the_refresh_token_and_client_secret_as_sent_and_url_encoded` | `cargo test` |

## 3. Account replacement, scopes, wrong state, expiry and endpoint substitution

> Exercise account replacement, changed scopes, wrong-state pastes, expired transactions, and token-endpoint
> substitution attempts.

| Case | Shown by | Runs where |
|---|---|---|
| Login again to the same account needs no owner presence | `crates/iron-vault/tests/credentials/login_again.rs::the_same_account_signed_in_again_replaces_the_record_without_presence` | `cargo test` |
| Another account needs owner presence; without it the record is unchanged | `crates/iron-vault/tests/credentials/login_again.rs::another_account_with_owner_presence_replaces_the_record`, `crates/iron-vault/tests/credentials/login_again.rs::another_account_without_owner_presence_leaves_the_record_as_it_was` | `cargo test` |
| An added scope or origin, or another client, needs owner presence; a removed scope does not | `crates/iron-vault/tests/credentials/login_again.rs::an_added_scope_needs_owner_presence`, `crates/iron-vault/tests/credentials/login_again.rs::an_added_origin_needs_owner_presence`, `crates/iron-vault/tests/credentials/login_again.rs::another_client_needs_owner_presence`, `crates/iron-vault/tests/credentials/login_again.rs::a_removed_scope_needs_no_owner_presence` | `cargo test` |
| The old grant is revoked after a change of account or client, and a refused or failed login revokes the new one | `crates/iron-vault/tests/credentials/revocation.rs::a_login_to_another_account_revokes_the_old_grant_once_written`, `crates/iron-vault/tests/credentials/revocation.rs::a_login_through_another_client_revokes_the_old_grant_with_the_old_client`, `crates/iron-vault/tests/credentials/revocation.rs::another_account_refused_at_owner_presence_revokes_the_new_grant`, `crates/iron-vault/tests/credentials/revocation.rs::a_login_that_ends_after_redemption_revokes_the_new_grant` | `cargo test` |
| `replace` of an account record that loaded is refused before any notice, its refresh token kept; a damaged one can be repaired | `crates/iron-vault/tests/credentials/replace_account.rs::replace_of_a_signed_in_account_as_static_is_refused_before_any_notice`, `crates/iron-vault/tests/credentials/replace_account.rs::replace_of_a_signed_in_account_as_basic_is_refused_before_any_notice`, `crates/iron-vault/tests/credentials/replace_account.rs::replace_of_an_account_that_needs_login_is_refused_before_any_notice`, `crates/iron-vault/tests/credentials/replace_account.rs::replace_of_an_unusable_account_is_refused_before_any_notice`, `crates/iron-vault/tests/credentials/replace_account.rs::replace_repairs_a_damaged_account_record` | `cargo test` |
| A pasted address with another state ends the login, with nothing sent | `crates/iron-vault/tests/credentials/login.rs::a_pasted_address_with_another_state_ends_the_login` | `cargo test` |
| A pasted address carrying `error` ends the login | `crates/iron-vault/tests/credentials/login.rs::a_pasted_address_with_an_error_ends_the_login` | `cargo test` |
| An account other than `--account`, or an `id_token` for another client, is refused | `crates/iron-vault/tests/credentials/login.rs::another_account_than_the_one_asked_for_is_refused`, `crates/iron-vault/tests/credentials/login.rs::an_id_token_for_another_client_is_refused` | `cargo test` |
| An account another record holds through the same client is refused | `crates/iron-vault/tests/credentials/login.rs::an_account_another_record_holds_with_the_same_client_is_refused` | `cargo test` |
| A requested scope left unticked is refused | `crates/iron-vault/tests/credentials/login.rs::a_requested_scope_left_ungranted_is_refused` | `cargo test` |
| Expired transaction: the prompt deadline closes the exchange and nothing is sent | `crates/iron-vault/tests/credentials/login.rs::the_prompt_deadline_closes_the_exchange_and_sends_nothing` | `cargo test` |
| A record removed, replaced or added under the name while the owner is at the browser ends the login before its code is redeemed; a refresh does not | `crates/iron-vault/tests/credentials/login_again.rs::a_login_whose_record_was_removed_meanwhile_is_refused_before_redemption`, `crates/iron-vault/tests/credentials/login_again.rs::a_login_whose_record_was_replaced_meanwhile_is_refused_before_redemption`, `crates/iron-vault/tests/credentials/login_again.rs::a_login_whose_free_name_was_signed_in_meanwhile_is_refused_before_redemption`, `crates/iron-vault/tests/credentials/login_again.rs::a_login_whose_free_name_took_another_kind_of_record_meanwhile_is_refused_before_redemption`, `crates/iron-vault/tests/credentials/login_again.rs::a_refresh_while_the_owner_is_at_the_browser_does_not_stop_the_login` | `cargo test` |
| An origin outside the definition's resource hosts, an unknown client, or a name holding another kind is refused before any notice | `crates/iron-vault/tests/credentials/login.rs::requests_that_cannot_be_written_are_refused_before_any_notice`, `crates/iron-vault/tests/credentials/login_again.rs::a_name_holding_another_kind_of_record_is_refused_before_any_notice` | `cargo test` |
| `*.example.com` admits `api.example.com` and refuses `example.com` and `a.b.example.com` | `crates/iron-vault-policy/src/provider_definition/host_pattern.rs::a_wildcard_matches_exactly_one_label`, `crates/iron-vault-policy/src/provider_definition/tests.rs::resource_origins_match_the_patterns_on_any_port` | `cargo test` |
| Token-endpoint substitution: a provider request to a URL not in the sealed definition, or to an origin the client record does not permit, is refused before it is sent | `crates/iron-vault-policy/src/provider_request/tests.rs::a_url_that_differs_from_the_definition_is_refused`, `crates/iron-vault-policy/src/provider_request/tests.rs::each_purpose_is_held_to_its_own_endpoint`, `crates/iron-vault-policy/src/provider_request/tests.rs::an_origin_missing_from_the_client_record_is_refused` | `cargo test` |
| The provider client never follows a redirect, trusts only the built-in roots, and sends nothing over a route's pinned CA | `crates/iron-vault/tests/upstream/provider_client.rs::a_redirect_comes_back_as_the_response_and_is_not_followed`, `crates/iron-vault/tests/upstream/provider_client.rs::a_certificate_outside_the_built_in_roots_fails_tls_and_is_certainly_not_delivered`, `crates/iron-vault/tests/upstream/provider_client.rs::a_client_over_a_routes_pinned_ca_sends_no_provider_request` | `cargo test` |
| The sealed definition cannot be changed by an update in place; a client record is never updated in place | `crates/iron-vault-store/src/vault/write_oauth_tests.rs::an_update_in_place_refuses_even_an_unchanged_client_record_and_touches_no_file`, `crates/iron-vault-store/src/vault/write_oauth_tests.rs::an_update_in_place_refuses_wider_resource_hosts_of_a_client_record_and_touches_no_file` | `cargo test` |
| A client record named as a route's credential does not activate | `crates/iron-vault/tests/credentials/add/oauth_client.rs::a_config_naming_the_client_record_as_a_route_credential_does_not_activate` | `cargo test` |

### Provider definitions

From oauth.md § Release checks: a definition with an unknown field, an `http` endpoint, a redirect other than
`http://127.0.0.1:<port>/`, a service-set `authorize_params` key, or a public-suffix resource host is refused.

| Case | Shown by | Runs where |
|---|---|---|
| Through `add --kind oauth-client`, before any prompt: a missing field, a public suffix, an unknown field, an `http` endpoint | `crates/iron-vault/tests/credentials/add/oauth_client.rs::an_invalid_definition_is_refused_before_any_prompt_naming_the_field` | `cargo test` |
| An unknown field, or an unknown or extended mechanism | `crates/iron-vault-policy/src/provider_definition/tests.rs::an_unknown_field_is_refused`, `crates/iron-vault-policy/src/provider_definition/tests.rs::an_unknown_or_extended_mechanism_is_refused` | `cargo test` |
| An endpoint that is not plain `https` | `crates/iron-vault-policy/src/provider_definition/tests.rs::an_endpoint_that_is_not_plain_https_is_refused` | `cargo test` |
| A redirect other than the loopback literal | `crates/iron-vault-policy/src/provider_definition/tests.rs::a_redirect_other_than_the_loopback_literal_is_refused` | `cargo test` |
| A service-set `authorize_params` key, in any case | `crates/iron-vault-policy/src/provider_definition/tests.rs::an_authorize_param_the_service_sets_is_refused_ignoring_case` | `cargo test` |
| A public-suffix resource host (`*.com`, `*.github.io`, `*.compute.amazonaws.com`) | `crates/iron-vault-policy/src/provider_definition/tests.rs::a_public_suffix_resource_host_is_refused_at_enrollment`, `crates/iron-vault-policy/src/provider_definition/host_pattern.rs::a_public_suffix_bare_or_after_a_wildcard_is_detected`, `crates/iron-vault-policy/src/provider_definition/host_pattern.rs::a_wildcard_whose_matches_are_public_suffixes_is_detected` | `cargo test` |
| A refresh margin outside 30 to 1800 seconds | `crates/iron-vault-policy/src/provider_definition/tests.rs::a_refresh_margin_outside_30_to_1800_is_refused` | `cargo test` |

## 4. Concurrent refresh, expiry margin and `401`

> Exercise concurrent refresh, expiry-margin behavior, and a `401` that drops only the token the request used and is
> never retried.

| Case | Shown by | Runs where |
|---|---|---|
| Concurrent caller requests during a refresh make one provider request and all carry its token | `crates/iron-vault/tests/credentials/oauth_route.rs::concurrent_requests_during_a_refresh_make_one_provider_request`, `crates/iron-vault/src/token_slots/tests.rs::concurrent_acquires_send_one_refresh_and_share_its_token` | `cargo test` |
| A token is used until only the refresh margin is left; a rotating provider refreshes at half the lifetime | `crates/iron-vault/src/token_slots/tests.rs::a_token_is_used_until_only_the_refresh_margin_is_left`, `crates/iron-vault/src/token_slots/rotation/tests.rs::a_rotating_refresh_starts_at_half_the_token_lifetime`, `crates/iron-vault-policy/src/provider_definition/tests.rs::the_refresh_margin_caps_for_never_and_floors_for_always` | `cargo test` |
| A failed refresh inside the margin keeps using the valid token, and is not retried within the minimum retry interval | `crates/iron-vault/src/token_slots/tests.rs::a_failed_refresh_inside_the_margin_keeps_using_the_valid_token`, `crates/iron-vault/src/token_slots/tests.rs::a_failed_refresh_is_not_retried_within_the_minimum_retry_interval`, `crates/iron-vault-policy/src/provider_definition/tests.rs::the_minimum_retry_interval_defaults_by_rotation` | `cargo test` |
| A `401` drops only the generation the request used | `crates/iron-vault/src/pipeline/tests/oauth.rs::a_401_drops_only_the_generation_the_request_used`, `crates/iron-vault/src/token_slots/tests.rs::only_the_current_generation_invalidates_the_token` | `cargo test` |
| A stream of `401`s through the proxy: one refresh, no request sent twice, `503 token_unavailable` after | `crates/iron-vault/tests/credentials/oauth_route.rs::a_stream_of_401s_refreshes_once_and_sends_no_request_twice`, `crates/iron-vault/src/pipeline/tests/oauth.rs::a_stream_of_401s_refreshes_at_most_once_per_minimum_retry_interval` | `cargo test` |
| A refused refresh (`invalid_grant`) makes the record need login: `503` with `credential_needs_login`, and no second provider request | `crates/iron-vault/tests/credentials/oauth_route.rs::a_refused_refresh_answers_503_and_logs_credential_needs_login`, `crates/iron-vault/src/token_slots/tests.rs::invalid_grant_makes_the_slot_need_login_and_says_so_once` | `cargo test` |
| An OAuth route carries the slot's access token as a bearer header; a rate-limited request never touches the slot | `crates/iron-vault/src/pipeline/tests/oauth.rs::an_oauth_route_carries_its_slots_access_token_as_a_bearer_header`, `crates/iron-vault/src/pipeline/tests/oauth.rs::a_rate_limited_request_never_touches_the_token_slot` | `cargo test` |
| A lock during a refresh leaves no token usable | `crates/iron-vault/src/token_slots/tests.rs::a_lock_during_a_refresh_leaves_no_token_usable` | `cargo test` |

## 5. Crash points of the rotation transaction

> Cut power or inject failures before the refresh request, after the provider response, during record replacement,
> and after directory fsync. Recover to either a valid durable token or `needs login`, never an uncertain old-token
> retry.

| Case | Shown by | Runs where |
|---|---|---|
| The marker is written before the request and the new refresh token before the access token is published | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_rotation_writes_the_marker_then_the_new_refresh_token_before_it_publishes` | `cargo test` |
| A crash at every filesystem call of the transaction, by the fault filesystem, opens to a token or needs login, never a replay | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_crash_at_any_filesystem_call_opens_to_a_token_or_needs_login_never_a_replay` | `cargo test` |
| A crash before the request or after the provider's response opens to needs login | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_crash_before_the_request_or_after_the_response_opens_to_needs_login`, `crates/iron-vault/src/token_slots/rotation/tests.rs::an_acquire_dropped_while_its_request_was_out_leaves_the_slot_needing_login` | `cargo test` |
| A failed marker write sends nothing | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_failed_marker_write_sends_nothing` | `cargo test` |
| A refused or uncertain rotation needs login and leaves the marker; a restart reads it and sends nothing | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_refused_rotation_needs_login_and_leaves_the_marker`, `crates/iron-vault/src/token_slots/rotation/tests.rs::an_uncertain_rotation_needs_login_and_leaves_the_marker`, `crates/iron-vault/src/token_slots/tests.rs::a_record_with_its_refresh_marker_set_needs_login_without_a_refresh` | `cargo test` |
| A failed completion write answers `503` until a retried write stores the new refresh token, even while the held-back token is valid and the service-wide lock is busy | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_failed_completion_write_holds_the_token_back_until_a_retried_write_stores_it` | `cargo test` |
| A config check in between keeps the slot; one that finds a marked record with no held-back slot (a restart) makes it need login | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_config_check_after_a_failed_completion_write_keeps_the_slot_and_the_next_acquire_retries_the_write`, `crates/iron-vault/src/token_slots/rotation/tests.rs::a_config_check_finds_a_marked_record_with_no_held_back_slot_needs_login` | `cargo test` |
| An undelivered request clears the marker; after two rotations it clears it with the second rotation's refresh token | `crates/iron-vault/src/token_slots/rotation/tests.rs::an_undelivered_rotation_clears_the_marker_and_answers_unavailable`, `crates/iron-vault/src/token_slots/rotation/tests.rs::an_undelivered_rotation_after_two_rotations_clears_the_marker_with_the_second_rotations_refresh_token` | `cargo test` |
| The next rotation sends the slot's refresh token, not the snapshot's | `crates/iron-vault/src/token_slots/rotation/tests.rs::the_next_rotation_sends_the_slots_refresh_token_not_the_snapshots` | `cargo test` |
| A rotating provider that answers without a refresh token keeps the old one | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_retried_completion_write_reports_whether_the_answer_rotated` | `cargo test` |
| A rotating provider declared `never` ends in needs login after a crash, never in a wrong send | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_rotating_provider_declared_never_ends_in_needs_login_after_a_crash_never_in_a_token_from_a_replay` | `cargo test` |
| A busy service-wide lock serves a valid token and refuses an expired one | `crates/iron-vault/src/token_slots/rotation/tests.rs::a_busy_lock_serves_a_valid_token_and_refuses_an_expired_one` | `cargo test` |
| GitHub App: a forced refresh, a durable rotation, then a restart, against the real provider | **owner**: K-418 | `owner, real provider` |

## 6. Request-content restrictions

> Refuse a disallowed query value or body field, a repeated parameter, a duplicated JSON key, a missing restricted
> field, an oversized body and a compressed body, each before the credential is resolved.

| Case | Shown by | Runs where |
|---|---|---|
| Every case | **not in this epic**: request-content restrictions (future spec §1.4) are outside EP-49 and have no epic yet | — |

## 7. Google application status and refresh-token lifetime

> Validate the actual Google OAuth application status, consent setup, refresh-token lifetime, and requested scopes
> for Naomi before documenting unattended operation. Verify whether tokens for the selected Google OAuth "Testing"
> configuration expire after seven days; do not treat that lifetime as a universal guarantee.

| Case | Shown by | Runs where |
|---|---|---|
| Internal user type: the refresh token survives a week of unattended running | **owner**: K-418 | `owner, real provider` |
| Does revoking one Google refresh token revoke the whole grant (decides oauth.md Login step 7) | **owner**: K-418 | `owner, real provider` |
| Requested scopes for Naomi: Gmail send, Calendar events and free/busy | **owner**: K-418 | `owner, real provider` |
