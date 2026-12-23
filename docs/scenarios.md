# Acceptance scenarios and where each is covered

**For:** maintainers. [← Documentation index](README.md)

These are the 38 scenarios proposed in the product review, checked against the implementation. "Test"
names a function in `tests/test_gate.py`. Where tsumikai behaves differently from the proposal, or does
not cover the case, the row says so.

Status: **Covered** (a test asserts it) · **Differs** (covered, with a deliberate difference) ·
**Partial** · **Not covered**.

## Evidence and precedence

| ID | Scenario | Expected | Status | Test or note |
|---|---|---|---|---|
| E01 | All required cases pass for the exact route and revision | Green | Covered | `test_new_route_with_control_and_passing_test_is_green` |
| E02 | The only passing test covers metadata; the change adds download | Amber | Covered | `test_new_route_without_tenant_evidence_is_amber_not_red`. A binding earns credit for its own route only. |
| E03 | A mandatory test is skipped, deleted or not collected | Amber | Covered | `test_skipped_test_is_not_evidence`, `test_unmatched_binding_is_reported_with_the_expected_id` |
| E04 | One required parameter fails, a sibling passes | Red | Covered | `test_junit_matching_rule`, `test_failing_verification_test_is_red` |
| E05 | A fixture fails before the control assertion | Amber | Covered | `test_fixture_error_is_unverified_not_a_failed_control` |
| E06 | XML is stale, from another repository, or from an untrusted producer | Amber | Covered | Stale revision: `test_junit_from_another_revision_is_not_evidence`. Another repository or an unapproved producer, with an evidence manifest and `evidence.provenance.mode: require`: `test_matching_revision_from_another_repository_is_rejected`, `test_matching_revision_from_an_unapproved_workflow_is_rejected`, and the amber result in `test_rejected_evidence_cannot_satisfy_a_mandatory_control`. Without a manifest, repository and producer are not checked. See [Evidence provenance](#evidence-provenance). |
| E07 | Two XML cases share a short name | Amber | Covered | `test_junit_matching_rule` (outcome `ambiguous`; the report lists the colliding IDs) |
| E08 | SARIF for this revision makes a context-dependent claim | Amber | Covered | `test_scanner_finding_needs_triage_and_blocks_only_when_policy_trusts_the_rule` |
| E09 | An AI hypothesis is the only reason for review | Amber | Covered | `test_hypotheses_can_ask_for_review_but_never_fail` |
| E09a | Policy requires independent scenarios and none are supplied, or their file is not from the approved job | Amber | Covered | `test_required_scenario_pass_missing_holds_the_change`, `test_scenarios_from_the_test_job_are_not_independent` |
| E10 | A required test fails and another obligation lacks evidence | Red, both shown | Covered | `test_a_confirmed_failure_and_a_missing_obligation_are_both_reported_under_red` |
| E11 | A retry failed a mandatory assertion, a later retry passed | Red | Partial | `test_junit_matching_rule`: `flakyFailure` / `rerunFailure` elements count as failed. A runner that records only the final attempt gives tsumikai nothing to see. |
| E12 | Only an expected failure, or an unexpected pass under xfail | Amber | Partial | `test_expected_failure_marker_earns_no_credit`. Read from the pytest source; other languages rely on the runner reporting the case as skipped. |
| E13 | A required matrix shard is absent | Amber | Partial | Bound tests in the missing shard are `not run`, so required controls go amber. There is no list of required producers, so a shard with no bound tests is not missed. |
| E14 | A mandatory assertion fails in advisory mode | Red in the report | Covered | `test_advisory_reports_the_real_verdict_but_does_not_enforce` |

## Governance and continuous review

| ID | Scenario | Expected | Status | Test or note |
|---|---|---|---|---|
| G01 | A feature adds a prohibited configuration and lists it in its own baseline | Red | Covered | Inputs come from the base revision and "existing" is computed by analysing base, so a baseline entry cannot hide a new threat. `test_public_access_to_private_store_is_red`, `test_exception_proposed_by_the_same_change_is_not_applied` |
| G02 | A new model exclusion would hide an unresolved check | Amber | Covered | `test_model_edits_in_a_change_do_not_scope_out_its_own_files` |
| G03 | An unapproved exception accompanies a confirmed high risk | Red | Covered | `test_exception_proposed_by_the_same_change_is_not_applied` |
| G04 | An approved, in-scope, unexpired exception | Green, shown | Covered | `test_exception_merged_to_base_is_green_visible_and_expires` |
| G05 | The exception applies in staging only; production has the risk | Red | Covered | Same test (`environment="prod"`) |
| G06 | A relied-on assumption expires | Amber | Differs | `test_expired_assumption_stops_counting_as_evidence`. It stops counting everywhere, and the report names it. In a change review it holds only new or changed routes; untouched routes show it as debt, and a `--full` review gates it. |
| G07 | Prior debt with identical exposure, outside the change | Green, visible | Covered | `test_existing_debt_does_not_block_unrelated_changes`. With `existing_debt: baseline-only` it must also be in the reviewed baseline: `test_existing_debt_can_be_required_to_be_in_the_reviewed_baseline` |
| G08 | An existing route loses assurance because a shared dependency changed | Amber | Covered | `test_shared_control_change_needs_proof_on_every_route_that_uses_it`, `test_change_in_a_called_function_marks_the_route_changed_and_reopens_its_gap` |
| G09 | The same route now has a failing mandatory assertion | Red | Covered | `test_failing_verification_test_is_red` (an unchanged route) |
| G10 | A baseline edit whose only evidence of review is a CODEOWNERS pattern | Amber | Differs | `test_head_inputs_are_honoured_only_when_base_policy_and_codeowners_allow_it`. The edit is not applied and a note asks for `--inputs-approved-by`; the colour is then whatever the unedited inputs give. |
| G11 | An accepted high risk remains after its exception expires | Red | Covered | `test_exception_merged_to_base_is_green_visible_and_expires` |
| G12 | An approved equivalent implementation satisfies the control | Green | Covered | `test_a_passing_test_verifies_the_control_even_when_the_strict_marker_is_absent`. Equivalence is shown by a passing bound test or by listing the marker under the convention. |

## Scope, execution and deployment

| ID | Scenario | Expected | Status | Test or note |
|---|---|---|---|---|
| S01 | An editorial-only change | Green, explained | Covered | `test_docs_only_change_is_green_with_explicit_classification` |
| S02 | A shared service changes with no route diff and callers cannot be resolved | Amber | Partial | Resolved callers (Python, by import, three calls deep) are reopened and listed by `tsumikai impact`: `test_impact_separates_direct_edits_from_routes_reached_through_changed_code`. A flow listed in an invariant is reopened: `test_invariant_change_in_an_unrouted_component_needs_its_end_to_end_test`. Callers reached through method calls, or in non-Python stacks, are not detected. |
| S03 | A router is mounted twice and one mount lacks evidence | Amber | Covered | `test_router_mounted_twice_yields_both_effective_routes`. Each effective route is its own element and needs its own evidence. Python only. |
| S04 | A material plan field is unknown until apply | Amber | Covered | `test_unresolvable_terraform_value_is_a_gap_until_the_plan_is_supplied`; plan `after_unknown` values are treated the same way |
| S05 | A plan violates a prohibited setting | Red | Covered | `test_prohibited_cloud_configuration_is_red`. The public-access-block finding states that the safeguard is off, not that objects are readable. |
| S06 | A deployment requests a different artefact from the one reviewed | Amber | Not covered | tsumikai has no artefact identity. Enforce in the deployment system. |
| S07 | Trusted policy cannot be loaded | Error | Covered | `test_untrustworthy_gate_inputs_give_no_verdict` |
| S08 | The comparison base cannot be resolved | Error | Covered | `test_unresolvable_base_is_an_error_not_a_colour_even_in_advisory` |
| S09 | The final required job sees a skipped or cancelled evaluator | Error | Partial | A pipeline property; nothing in tsumikai can observe its own absence. `docs/ci.md` says how to keep the gate job from being skipped, and the Action integration workflow's `action integration required` job is written to fail on any failed, cancelled or skipped dependency, though no run has yet shown it doing so. The `interrupted-evaluator` scenario asserts that an evaluator killed mid-run leaves no decision. See [Action integration](../integration/README.md). |
| S10 | A required scanner timed out; other evidence is usable | Amber | Differs | A SARIF file the pipeline names but cannot supply is exit 3: `test_missing_scanner_input_and_usage_errors_are_errors`. There is no list of required scanners, so a scanner that is simply not passed is not missed. |
| S11 | Approvals concern an older candidate | Amber | Not covered | Approvals are attested by the pipeline (`--reviewed-by`, `--inputs-approved-by`); tsumikai does not query the Git host. |
| S12 | Two mandatory controls, one with adequate evidence | Amber | Covered | Each control is its own gate item. `test_marker_without_passing_test_is_amber_for_mandatory_control`, `test_a_confirmed_failure_and_a_missing_obligation_are_both_reported_under_red` |

## Added since: evidence belongs to one operation

Two operations on the same resource, `GET /exports/{export_id}` and `GET /exports/{export_id}/download`,
each need their own evidence for the same control.

| Scenario | Expected | Test |
|---|---|---|
| Only the metadata test passes; the download test has no result | Metadata verified, download amber | `test_metadata_evidence_cannot_satisfy_the_download_operation` |
| No test is bound to the download operation at all | Download amber; the report names the test to write | `test_a_download_operation_with_no_test_bound_stays_unresolved` |
| The download test passes, fails or is skipped | Green, red or amber for the download operation only | `test_download_evidence_is_evaluated_only_for_the_download_operation` |

## Added since: parsed is not understood

| Scenario | Expected | Test |
|---|---|---|
| A change edits a Django URL configuration: `path()`, `re_path()`, `include()`, a nested URLconf, a Django REST Framework router | Amber "Unsupported framework coverage", file and framework named, with what clears it | `test_a_basic_django_url_configuration_is_named_as_one`, `test_django_include_and_re_path_are_reported`, `test_a_nested_url_configuration_is_found_through_include`, `test_django_rest_framework_router_registration_is_reported` |
| A Django route changes with no API inventory; and with `coverage_gaps: advisory` | Amber; with `advisory`, green with the gap listed | `test_changed_django_routes_follow_the_coverage_policy` |
| A Django URL configuration changes and an OpenAPI document declares some of its routes | Amber; the gap names each route the document does not account for; the document stays inventory only | `test_django_routes_are_read_and_compared_with_the_document` |
| Every Django route is read exactly and declared in the document | The URLconf gap clears; each operation is declared-only and still needs evidence | `test_a_complete_document_clears_the_urlconf_gap_without_crediting_any_control` |
| The view behind a matched Django route changes | The operation shows as changed | `test_a_changed_view_behind_a_matched_route_shows_as_a_changed_operation` |
| A Django route cannot be read exactly: unstated methods, an outside include, an unknown base class, a wrapper, a star import, inline views | Unresolved; the gap stays and gives the reason | `test_what_django_cannot_state_exactly_is_unresolved_and_keeps_the_gap`, `test_default_router_root_and_unknown_viewset_bases`, `test_anything_that_could_hide_a_route_keeps_the_gap`, `test_actions_of_a_base_viewset_in_the_repository_are_routes_too` |
| A URLconf includes a module chosen at run time | Files that assign `urlpatterns` become gaps | `test_a_module_included_at_run_time_makes_candidate_files_a_gap` |
| A file uses Django Ninja | Gap naming Django Ninja; its routes are never matched to a document | `test_django_ninja_is_named_and_its_routes_are_not_paired` |
| Ordinary Python has a variable named `urlpatterns` | No Django warning | `test_an_unrelated_urlpatterns_variable_is_not_django`, `test_fastapi_and_flask_extraction_is_unchanged_by_django_detection` |
| A change adds or edits files of a framework tsumikai does not extract (Django, gRPC, GraphQL…) | Amber, framework named; stays listed as unsupported on later runs | `test_django_files_are_a_visible_gap_not_a_silent_pass`, `test_unsupported_frameworks_in_pattern_languages_are_flagged` |
| OpenAPI and code disagree | Reported both ways; contract-only operations need proof | `test_openapi_is_reconciled_with_code_not_trusted` |
| Source and document agree | `matched` | `test_matching_source_and_specification` |
| Same template, different parameter names | `matched`, both spellings kept | `test_equivalent_path_parameters_with_different_names_keep_both_identities` |
| Operation only in the document | `specification_only` | `test_missing_source_operation_is_specification_only` |
| Operation only in source | `source_only` | `test_missing_specification_operation_is_source_only` |
| Same path, different HTTP methods | `conflicting`; never paired | `test_conflicting_http_methods_are_never_paired` |
| More than one possible counterpart | `ambiguous`; no pairing | `test_ambiguous_route_templates_get_no_pairing` |
| Two services with similar paths | Kept apart by document scope | `test_multiple_services_with_similar_paths_stay_apart` |
| Empty or incomplete document, or incomplete source analysis | Document reported `empty`; operations `unresolved` | `test_empty_or_incomplete_openapi_inventory`, `test_an_empty_document_is_reported` |
| Reconciliation in the Markdown, console, coverage and JSON outputs | Present in each; earlier JSON fields kept | `test_reconciliation_is_in_every_report_and_old_fields_remain` |
| The document declares `security` for an operation | No control is credited | `test_an_openapi_declaration_never_establishes_a_control` |
| Many findings share one root cause | One summary line; every item kept | `test_many_findings_with_one_root_cause_are_one_line` |
| New files are not staged | Reported as not evaluated | `test_doctor_and_untracked_files` |

## Added since: control composition

| Scenario | Expected | Test |
|---|---|---|
| One alternative of an `any_of` has its own passing test | Requirement met | `test_one_alternative_with_its_own_passing_test_meets_an_any_of` |
| An alternative is met but a control beside it in the `all_of` is not | Amber for the missing control only | `test_a_met_alternative_never_hides_a_missing_member_of_the_all_of` |
| No alternative is proven | Amber, alternatives listed | `test_an_any_of_with_no_proven_alternative_is_amber_and_lists_them` |
| One alternative fails while another passes | Red | `test_a_failing_alternative_is_not_outvoted_by_a_passing_one` |
| Nested groups; the original list form | Same meaning and the same threat IDs as before | `test_nested_groups_and_the_list_form_keep_their_meaning` |
| A malformed group, or an unknown control | Input error, no verdict | `test_malformed_compositions_are_input_errors` |
| A repository defines its own controls | Validated and listed | `test_model_defined_controls_are_validated_and_listed` |

## Evidence provenance

Added with [evidence provenance](provenance.md). Tests are in `tests/test_provenance.py`.

| Scenario | Expected | Test |
|---|---|---|
| Valid evidence from an approved producer | `verified`; credit under `require` | `test_evidence_from_an_approved_producer_is_verified`, `test_verified_evidence_gets_credit_under_require` |
| Matching revision, incorrect repository | `repository_mismatch` | `test_matching_revision_from_another_repository_is_rejected` |
| Matching revision, incorrect workflow | `producer_mismatch` | `test_matching_revision_from_an_unapproved_workflow_is_rejected` |
| Incorrect job identity | `producer_mismatch` | `test_evidence_from_the_wrong_job_is_rejected` |
| Evidence digest mismatch | `integrity_failure` | `test_a_file_changed_after_the_manifest_was_written_fails_integrity`, `test_a_rewritten_manifest_does_not_hide_a_file_the_run_never_uploaded` |
| Expired evidence | `expired` | `test_old_evidence_is_expired`, `test_evidence_from_a_superseded_attempt_is_expired` |
| Missing required matrix job | `incomplete` | `test_a_missing_required_matrix_job_makes_the_evidence_incomplete` |
| Incomplete evidence production | `incomplete` | `test_evidence_production_that_did_not_finish_is_incomplete` |
| Duplicate or ambiguous records | `ambiguous`; an identical copy is one record | `test_duplicate_or_conflicting_records_are_ambiguous` |
| Local evidence without verified provenance | `unverified`; credit in `report` mode, none under `require` | `test_local_evidence_without_a_provider_is_unverified`, `test_the_same_evidence_keeps_its_credit_in_report_mode` |
| Invalid evidence and a mandatory control | Amber, never green | `test_rejected_evidence_cannot_satisfy_a_mandatory_control`, `test_unverified_evidence_cannot_satisfy_a_mandatory_control_under_require` |
| A failing test in rejected evidence | Amber, not red | `test_a_failing_test_in_rejected_evidence_is_amber_not_red` |
| The change edits the producing workflow | `producer_mismatch` | `test_evidence_from_a_workflow_the_change_edits_is_rejected` |
| The CI provider cannot be reached | Exit 3 under `require`, a note in `report` mode | `test_a_provider_failure_is_a_run_error_not_a_finding` |
| A scan of unverified origin | Triage only, cannot block | `test_a_scan_of_unverified_origin_cannot_block_under_require` |
| Hostile or sensitive manifest values | Not copied into the report | `test_hostile_manifest_values_do_not_reach_the_report` |
| The GitHub provider, against a local stand-in for the API | Verified, rejected and operational-error paths | `test_github_provider_*` |
| The GitHub provider, against GitHub itself | Verified; wrong job and changed file rejected | `provenance` jobs in the [integration workflow](../integration/README.md#evidence-provenance-jobs) |

## Not in these scenarios, and not built

- Data-flow graphs and trust boundaries derived from code (`tsumikai graph`).
- Evidence provenance on CI systems other than GitHub Actions, and signed attestations.
- Several required controls per rule, and OWASP ASVS mappings.
- Monorepo support with one model per service.
- Ticketing integrations.
- A measured false-green / false-red rate on a labelled set of historical changes. The tests above show
  the gate does what it specifies; they do not show how accurate its rules are on real code.
