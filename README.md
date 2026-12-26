# HookPact

**Bilateral Webhook Integration Readiness & Drift-Guarded Pact Registry on GenLayer (`v0.4.0`)**

`HookPact` (`contracts/hookpact.py`) is a standalone GenLayer Intelligent Contract that prevents silent event loss at the boundary between official upstream webhook publishers (`GitHub`, `Okta`, `Sanity`, `Slack`) and downstream consumer services. Before an integration can be countersigned into `ACTIVE` production status, GenLayer validators fetch the publisher's official documentation, extract its synchronous HTTP acknowledgment deadline and default automatic retry policy from live English prose, deterministically verify supporting quotes and numeric/word tokens, and enforce latency-margin and retry-resilience constraints on-chain.

---

## Why an Intelligent Contract Is Required

Webhook publishers do not expose machine-readable JSON endpoints describing their HTTP response deadlines or automatic redelivery policies, and each vendor expresses those limits differently in prose documentation:

| `platform_id` | Canonical Platform | Official Documentation Source | HTTP Ack Timeout | Auto Retry | Default Max Retries | Prose Nuance Handled by Consensus |
|---|---|---|---:|---|---:|---|
| `github` | GitHub Webhooks | `https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries` | `10s` (`10,000 ms`) | `false` | `0` | Digit timeout (`10 seconds`) paired with natural-language negation (`GitHub does not automatically redeliver failed deliveries.`) |
| `okta` | Okta Event Hooks | `https://developer.okta.com/docs/concepts/event-hooks/` | `3s` (`3,000 ms`) | `true` | `1` | English number words (`enforces a default timeout of three seconds`, `attempts at most one retry`) alongside 4xx vs 5xx retry rules |
| `sanity` | Sanity Webhooks | `https://www.sanity.io/docs/webhooks` | `30s` (`30,000 ms`) | `true` | `2` | English frequency adverb (`retry sending a webhook request twice`) adjacent to a `30-second interval` backoff distractor |
| `slack` | Slack Events API | `https://api.slack.com/apis/events-api` | `3s` (`3,000 ms`) | `true` | `3` | English prose (`within three seconds`, `retry three times`) alongside rate-limit figures and optional opt-in add-ons |

Naive regexes fail on word-numbers (`three seconds`, `one retry`, `twice`), Delivery-semantics phrases (`at-least-once` vs `once`), and adjacent backoff intervals (`30-second interval` vs `30 seconds` timeout). `HookPact` combines LLM comprehension inside `gl.vm.run_nondet` with strict deterministic quote and boundary-token grounding so every validator reaches exact agreement while blocking hallucinations and Byzantine leader payloads.

---

## Security & Trust Architecture

1. **Immutable Canonical Source Provenance (`user_supplied_urls_allowed = false`)**
   - `CANONICAL_PLATFORMS` hardcodes the exact `(platform_name, docs_url)` tuple for every supported `platform_id` (`github`, `okta`, `sanity`, `slack`).
   - No write method, constructor parameter, or caller input can register, override, or redirect a documentation URL to an attacker-controlled server.
2. **Zero Caller Text in LLM Prompts (`zero_user_text_in_llm_prompt = true`)**
   - Caller metadata such as `consumer_tag` is validated against `^[a-z0-9][a-z0-9._-]{1,47}$` and stored on-chain, and is never interpolated into the LLM prompt.
   - Prompts receive only the hardcoded `platform_name` from `CANONICAL_PLATFORMS` and sanitized documentation text wrapped in `<UNTRUSTED_VENDOR_DOCS>` tags.
3. **Bilateral Separation of Duties (`operator_self_sign_allowed = false`)**
   - `propose_pact` enforces `operator != owner` and `operator != 0x0000000000000000000000000000000000000000`.
   - The relying `owner` proposes SLA requirements, submits re-benchmarked consumer profiles (`remediate_pact`), and may decommission pacts (`cancel_pact`).
   - Only the designated `operator` can countersign `activate_pact` after GenLayer consensus marks the pact `VERIFIED`.
4. **Byzantine-Leader Resistant Custom Validator (`gl.vm.run_nondet`)**
   - Enforces `type(leader_data) is dict`, exact 7-key schema (`NONDET_KEYS`), and exact primitive types via `type(v) is ...` (`bool` rejected for `int`; `int` rejected for `bool`).
   - Enforces canonical zeroed payloads on `ERROR` and `UNCLEAR`, requiring validators to independently reproduce the exact `ERROR` kind or `UNCLEAR` outcome.
   - Verifies that `timeout_quote` and `retry_quote` appear verbatim in the validator's own fetched page text (after quote-aware HTML stripping and inline-punctuation normalization), contain required domain lexical cues, and match the extracted integer values across digits and English number/multiplicity words while filtering false positives (`at-least-once`, `30-second interval`).
   - Runs independent validator LLM extraction and requires exact equality on `ack_timeout_seconds`, `auto_retry`, and `max_retries`.

---

## Pact State Machine & Readiness Math

### States
- `PROPOSED`: Created by `owner` via `propose_pact` (or reset via `remediate_pact`); awaiting `evaluate_pact`.
- `VERIFIED`: Passed GenLayer consensus (`COMPLIANT`); awaiting `operator` countersignature via `activate_pact`.
- `ACTIVE`: Countersigned by `operator`; eligible for ongoing `audit_live_drift` checks against live vendor documentation.
- `REJECTED`: Failed synchronous ack deadline or retry resilience floor during `evaluate_pact`.
- `DRIFT_SUSPENDED`: Previously `ACTIVE` pact automatically suspended by `audit_live_drift` after upstream vendor tightened timeout or retry limits; transient HTTP `5xx` errors log an `UNCLEAR` audit entry without falsely suspending a live pact.
- `HALTED_UNCLEAR`: Reached `3` consecutive inconclusive (`UNCLEAR`) evaluations in `PROPOSED` state.
- `CANCELLED`: Terminated by `owner` via `cancel_pact`.

### Deterministic Readiness Rules
Given consumer `p99_ack_ms`, `headroom_pct`, `required_retries`, and `replay_worker_enabled`, against extracted vendor `ack_timeout_seconds`, `auto_retry`, and `max_retries`:

- `ack_budget_ms = ack_timeout_seconds * 1000`
- `headroom_ms = ceil(p99_ack_ms * headroom_pct / 100) = (p99_ack_ms * headroom_pct + 99) // 100`
- `effective_ack_ms = p99_ack_ms + headroom_ms`

Verdict precedence:
1. `ACK_DEADLINE_EXCEEDED`: `effective_ack_ms > ack_budget_ms` (cannot be bypassed by `replay_worker_enabled`, because synchronous HTTP timeouts trigger delivery failures and publisher auto-disabling).
2. `NO_AUTO_RETRY_UNMITIGATED`: `auto_retry is False and required_retries > 0 and not replay_worker_enabled`.
3. `RETRY_FLOOR_SHORTFALL`: `auto_retry is True and max_retries < required_retries and not replay_worker_enabled`.
4. `COMPLIANT`: All synchronous latency and retry durability constraints hold.

---

## Public Interface

### Write Methods
- `propose_pact(platform_id, consumer_tag, operator_addr, p99_ack_ms, headroom_pct, required_retries, replay_worker_enabled) -> int`
- `evaluate_pact(pact_id) -> str`
- `activate_pact(pact_id) -> str`
- `audit_live_drift(pact_id) -> str`
- `remediate_pact(pact_id, new_p99_ack_ms, replay_worker_enabled) -> str`
- `cancel_pact(pact_id) -> str`

### View Methods
- `list_supported_platforms() -> dict`
- `get_platform(platform_id) -> dict`
- `get_pact(pact_id) -> dict`
- `get_pact_count() -> int`
- `get_verification(verification_id) -> dict`
- `get_verification_count() -> int`
- `is_pact_verified(pact_id) -> bool`
- `is_pact_active(pact_id) -> bool`
- `protocol_spec() -> dict`

---

## Live GenLayer Studio Deployment (Studionet)

- **Network:** GenLayer Studio (`Studionet`, Chain ID `61999`)
- **Contract Address:** `0x0029d7fae2508Cf7149F404A07f1237C7F197A69`
- **Explorer Contract Page:** `https://explorer-studio.genlayer.com/address/0x0029d7fae2508Cf7149F404A07f1237C7F197A69`
- **Owner Account:** `0x1C95Ba0bC5EccCe362eaEb8aD5aD5F60B9604d4f`
- **Counterparty Operator Account:** `0xb667a186714465Bc5F5D1f46bF34b98B6A0870E5`
- **Deployment & Verification Manifest:** [`evidence/studio_deployment.json`](evidence/studio_deployment.json)

| Step | Action | Result | Explorer Transaction |
|---|---|---|---|
| 1 | Deploy `HookPact` | `SUCCESS` (`MAJORITY_AGREE`) | `https://explorer-studio.genlayer.com/tx/0xa2c1c667136335f15b0485c72f169cf622889b0f826396c5d9dee0000accbe6f` |
| 2 | `propose_pact('okta', 'okta-iam-sync', ..., 1500, 20, 1, False)` | `pact_id = 1` (`PROPOSED`) | `https://explorer-studio.genlayer.com/tx/0xc8dbedf4f295a48652e6611a852ee4c1720ff54813fc0d180551724e2ca4e50c` |
| 3 | `evaluate_pact(1)` against live Okta docs (`3s` timeout, `1` retry) | `COMPLIANT` (`VERIFIED`) | `https://explorer-studio.genlayer.com/tx/0x082a7fcdd04097975fc2b1ada1045560dc2c678c5e1ea52b5c2e788a605fb1cc` |
| 4 | `activate_pact(1)` countersigned by operator `0xb667...70E5` | `ACTIVE` (`is_pact_active = true`) | `https://explorer-studio.genlayer.com/tx/0x746e9ba3a2708f8ff4d2aecea43e94a63f8e886eb6a64a3feeff1305f2112e6d` |
| 5 | `propose_pact('github', 'gh-audit-relay', ..., 1200, 19, 2, False)` | `pact_id = 2` (`PROPOSED`) | `https://explorer-studio.genlayer.com/tx/0x61d37d0bf729fef740e62b6d85186fcb51d7ebfd3d9c603a77216d29fe3906d1` |
| 6 | `evaluate_pact(2)` against live GitHub docs (`10s` timeout, `0` auto-retries) | `NO_AUTO_RETRY_UNMITIGATED` (`REJECTED`) | `https://explorer-studio.genlayer.com/tx/0xc92f760aad3505b193c67438cead7f5530da286ef0117ff8d0d791deb4066fce` |

---

## Local Verification

```bash
pip install -r requirements.txt
genvm-lint check contracts/hookpact.py
genvm-lint typecheck contracts/hookpact.py
pytest -v tests/direct/test_hookpact.py
