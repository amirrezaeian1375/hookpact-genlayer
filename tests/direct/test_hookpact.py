import json
import re
import pytest

HTML_GITHUB_WEBHOOKS = """
<!doctype html>
<html>
<head>
  <title>Handling failed webhook deliveries - GitHub Docs</title>
  <script>
    window.__INJECT__ = "takes longer than 99 seconds to respond and retry 99 times";
  </script>
</head>
<body>
  <h1>Handling failed webhook deliveries</h1>
  <p>
    GitHub does not automatically redeliver failed webhook deliveries,
    but you can handle failed deliveries manually or by writing code.
  </p>
  <p>
    A webhook delivery can fail for multiple reasons. For example, if your
    server is down or takes longer than 10 seconds to respond, GitHub will
    record the delivery as a failure. GitHub does not automatically redeliver
    failed deliveries.
  </p>
</body>
</html>
"""

HTML_OKTA_HOOKS = """
<!doctype html>
<html>
<head><title>Event hooks | Okta Developer</title></head>
<body>
  <h1>Event hooks</h1>
  <p>Okta delivers events on a best-effort basis. Events are delivered at least once.</p>
  <h2>Timeout and retry</h2>
  <p>
    When Okta calls your external service, it enforces a default timeout of
    three seconds. Okta attempts at most one retry. Responses with a 4xx status
    code aren&#39;t retried. Response with a 5xx status code are retried.
  </p>
  <p>
    Note: Ensure that your external service can send responses to requests from
    Okta within the three-second timeout limit.
  </p>
</body>
</html>
"""

HTML_SANITY_WEBHOOKS = """
<!doctype html>
<html>
<head><title>Webhooks | Sanity Docs</title></head>
<body>
  <h1>Webhooks</h1>
  <p class="[&>span:not(:last-child)]:mb-4">
    Because webhooks will sometimes be retried, and our system has at-least-once delivery.
  </p>
  <h2>Technical limits, retry policy, and timeouts</h2>
  <ul class="[&>li:not(:last-child)]:mb-8 text-fg-dim">
    <li>Webhooks are limited to one concurrent request.</li>
    <li>
      We will retry sending a webhook request twice, with a 30-second interval
      between each attempt. This limit is subject to change in the future.
    </li>
    <li>A webhook request will time out after 30 seconds.</li>
  </ul>
</body>
</html>
"""

HTML_SLACK_EVENTS = """
<!doctype html>
<html>
<head><title>Using the Slack Events API | Slack</title></head>
<body>
  <h1>Using the Slack Events API</h1>
  <p>
    Your app should respond to the event request with an HTTP 2xx
    <strong>within three seconds</strong>. If it does not, we&#39;ll consider
    the event delivery attempt failed. After a failure, we&#39;ll retry three
    times, backing off exponentially.
  </p>
  <p>
    Failure conditions: http_timeout : Your server took longer than 3 seconds
    to respond to the previous event delivery attempt.
  </p>
</body>
</html>
"""


def llm_str(payload: dict) -> str:
    return json.dumps(json.dumps(payload))


def addr_hex(raw_addr: bytes) -> str:
    return "0x" + raw_addr.hex()


def mock_platform_docs(
    direct_vm, url_pattern: str, html_body: str, llm_payload: dict
) -> None:
    direct_vm.clear_mocks()
    direct_vm.mock_web(url_pattern, {"status": 200, "body": html_body})
    direct_vm.mock_llm(
        r".*Extract the default webhook HTTP delivery policy.*",
        llm_str(llm_payload),
    )


def test_immutable_canonical_platform_catalog_and_spec(
    direct_vm, direct_deploy, direct_alice
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    catalog = contract.list_supported_platforms()
    assert catalog["count"] == 4
    assert sorted(catalog["platforms"].keys()) == [
        "github",
        "okta",
        "sanity",
        "slack",
    ]
    gh = contract.get_platform("GitHub")
    assert gh["platform_id"] == "github"
    assert gh["platform_name"] == "GitHub Webhooks"
    assert (
        gh["docs_url"]
        == "https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries"
    )

    spec = contract.protocol_spec()
    assert spec["immutable_canonical_sources"] is True
    assert spec["user_supplied_urls_allowed"] is False
    assert spec["operator_self_sign_allowed"] is False
    assert spec["zero_user_text_in_llm_prompt"] is True

    with direct_vm.expect_revert("unsupported platform_id"):
        contract.get_platform("https://evil.example.com/webhooks")


def test_slack_word_numbers_inline_tag_punctuation_and_bilateral_activation(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # p99=2200ms + 25% headroom (550ms) = 2750ms <= 3000ms; retries 3 >= 3
    pid = contract.propose_pact(
        "slack",
        "slack-events-ingestor",
        addr_hex(direct_bob),
        2200,
        25,
        3,
        False,
    )
    assert pid == 1
    assert contract.get_pact_count() == 1
    assert contract.is_pact_verified(pid) is False
    assert contract.is_pact_active(pid) is False

    # Note LLM omits artificial space before period from <strong>within three seconds</strong>.
    mock_platform_docs(
        direct_vm,
        r".*api\.slack\.com/apis/events-api.*",
        HTML_SLACK_EVENTS,
        {
            "status": "OK",
            "ack_timeout_seconds": 3,
            "auto_retry": True,
            "max_retries": 3,
            "timeout_quote": (
                "Your app should respond to the event request with an HTTP 2xx "
                "within three seconds."
            ),
            "retry_quote": (
                "After a failure, we'll retry three times, backing off exponentially."
            ),
        },
    )

    verdict = contract.evaluate_pact(pid)
    assert verdict == "COMPLIANT"
    assert direct_vm.run_validator() is True
    assert contract.is_pact_verified(pid) is True
    assert contract.is_pact_active(pid) is False

    rec = contract.get_pact(pid)
    assert rec["status"] == "VERIFIED"
    assert rec["ack_timeout_seconds"] == 3
    assert rec["ack_budget_ms"] == 3000
    assert rec["effective_ack_ms"] == 2750
    assert rec["auto_retry"] is True
    assert rec["max_retries"] == 3

    # Owner cannot self-countersign activate_pact; only designated operator (Bob) can
    with direct_vm.expect_revert("only designated operator may countersign"):
        contract.activate_pact(pid)

    direct_vm.sender = direct_bob
    new_state = contract.activate_pact(pid)
    assert new_state == "ACTIVE"
    assert contract.is_pact_active(pid) is True
    assert contract.is_pact_verified(pid) is True


def test_github_zero_auto_retry_rejection_and_replay_worker_remediation(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # Fast ack (800ms + 20% = 960ms <= 10000ms), requires 2 retries, no replay worker
    pid = contract.propose_pact(
        "github",
        "gh-audit-relay",
        addr_hex(direct_bob),
        800,
        20,
        2,
        False,
    )

    mock_platform_docs(
        direct_vm,
        r".*docs\.github\.com/en/webhooks.*",
        HTML_GITHUB_WEBHOOKS,
        {
            "status": "OK",
            "ack_timeout_seconds": 10,
            "auto_retry": False,
            "max_retries": 0,
            "timeout_quote": (
                "For example, if your server is down or takes longer than 10 seconds "
                "to respond, GitHub will record the delivery as a failure."
            ),
            "retry_quote": "GitHub does not automatically redeliver failed deliveries.",
        },
    )

    verdict = contract.evaluate_pact(pid)
    assert verdict == "NO_AUTO_RETRY_UNMITIGATED"
    assert direct_vm.run_validator() is True

    rec = contract.get_pact(pid)
    assert rec["status"] == "REJECTED"
    assert rec["auto_retry"] is False
    assert rec["max_retries"] == 0
    assert contract.is_pact_verified(pid) is False

    # Operator cannot unilaterally remediate owner's benchmarked profile
    direct_vm.sender = direct_bob
    with direct_vm.expect_revert("only pact owner may submit re-benchmarked remediation"):
        contract.remediate_pact(pid, 800, True)

    # Owner enables replay worker after verifying out-of-band GitHub REST redelivery poller
    direct_vm.sender = direct_alice
    reset_state = contract.remediate_pact(pid, 800, True)
    assert reset_state == "PROPOSED"

    # Operator triggers consensus evaluation on remediated pact and activates it
    direct_vm.sender = direct_bob
    verdict2 = contract.evaluate_pact(pid)
    assert verdict2 == "COMPLIANT"
    assert contract.activate_pact(pid) == "ACTIVE"
    assert contract.is_pact_active(pid) is True


def test_okta_and_sanity_word_multiplicity_and_retry_floor_shortfall(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # 1) Okta: 3s timeout, 1 retry ("one retry"). Require 2 retries without replay -> shortfall
    pid_okta = contract.propose_pact(
        "okta",
        "okta-iam-sync",
        addr_hex(direct_bob),
        1500,
        20,
        2,
        False,
    )
    mock_platform_docs(
        direct_vm,
        r".*developer\.okta\.com/docs/concepts/event-hooks.*",
        HTML_OKTA_HOOKS,
        {
            "status": "OK",
            "ack_timeout_seconds": 3,
            "auto_retry": True,
            "max_retries": 1,
            "timeout_quote": (
                "When Okta calls your external service, it enforces a default "
                "timeout of three seconds."
            ),
            "retry_quote": "Okta attempts at most one retry.",
        },
    )
    assert contract.evaluate_pact(pid_okta) == "RETRY_FLOOR_SHORTFALL"
    assert direct_vm.run_validator() is True
    assert contract.get_pact(pid_okta)["status"] == "REJECTED"

    # 2) Sanity: 30s timeout, 2 retries ("twice" alongside "30-second interval")
    pid_sanity = contract.propose_pact(
        "sanity",
        "cms-cache-purger",
        addr_hex(direct_bob),
        12000,
        50,
        2,
        False,
    )
    mock_platform_docs(
        direct_vm,
        r".*sanity\.io/docs/webhooks.*",
        HTML_SANITY_WEBHOOKS,
        {
            "status": "OK",
            "ack_timeout_seconds": 30,
            "auto_retry": True,
            "max_retries": 2,
            "timeout_quote": "A webhook request will time out after 30 seconds.",
            "retry_quote": (
                "We will retry sending a webhook request twice, with a 30-second "
                "interval between each attempt."
            ),
        },
    )
    assert contract.evaluate_pact(pid_sanity) == "COMPLIANT"
    assert direct_vm.run_validator() is True
    rec = contract.get_pact(pid_sanity)
    assert rec["ack_budget_ms"] == 30000
    assert rec["effective_ack_ms"] == 18000
    assert rec["max_retries"] == 2


def test_ack_deadline_exceeded_not_bypassed_by_replay_worker_and_ceiling_math(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # 2728ms + ceil(2728 * 10 / 100) = 2728 + 273 = 3001ms > 3000ms Slack deadline!
    # Even with replay_worker_enabled=True, synchronous HTTP timeout breaches fail.
    pid = contract.propose_pact(
        "slack",
        "slow-sync-handler",
        addr_hex(direct_bob),
        2728,
        10,
        0,
        True,
    )
    mock_platform_docs(
        direct_vm,
        r".*api\.slack\.com/apis/events-api.*",
        HTML_SLACK_EVENTS,
        {
            "status": "OK",
            "ack_timeout_seconds": 3,
            "auto_retry": True,
            "max_retries": 3,
            "timeout_quote": (
                "Your server took longer than 3 seconds to respond to the previous "
                "event delivery attempt."
            ),
            "retry_quote": (
                "After a failure, we'll retry three times, backing off exponentially."
            ),
        },
    )
    assert contract.evaluate_pact(pid) == "ACK_DEADLINE_EXCEEDED"
    rec = contract.get_pact(pid)
    assert rec["status"] == "REJECTED"
    assert rec["effective_ack_ms"] == 3001
    assert rec["ack_budget_ms"] == 3000
    assert contract.is_pact_verified(pid) is False


def test_live_vendor_drift_audit_suspends_on_policy_tightening_but_survives_503(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # Initially verified against GitHub 10s timeout: 4500ms + 20% = 5400ms <= 10000ms
    pid = contract.propose_pact(
        "github",
        "gh-sec-scanner",
        addr_hex(direct_bob),
        4500,
        20,
        0,
        False,
    )
    mock_platform_docs(
        direct_vm,
        r".*docs\.github\.com/en/webhooks.*",
        HTML_GITHUB_WEBHOOKS,
        {
            "status": "OK",
            "ack_timeout_seconds": 10,
            "auto_retry": False,
            "max_retries": 0,
            "timeout_quote": (
                "For example, if your server is down or takes longer than 10 seconds "
                "to respond, GitHub will record the delivery as a failure."
            ),
            "retry_quote": "GitHub does not automatically redeliver failed deliveries.",
        },
    )
    assert contract.evaluate_pact(pid) == "COMPLIANT"
    direct_vm.sender = direct_bob
    assert contract.activate_pact(pid) == "ACTIVE"

    # 1) Transient upstream 503 during drift audit logs UNCLEAR without false suspension
    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*docs\.github\.com/en/webhooks.*",
        {"status": 503, "body": "Service Unavailable"},
    )
    drift_res_503 = contract.audit_live_drift(pid)
    assert drift_res_503 == "UNCLEAR"
    assert direct_vm.run_validator() is True
    assert contract.is_pact_active(pid) is True
    vlog = contract.get_verification(contract.get_verification_count())
    assert vlog["phase"] == "DRIFT_AUDIT"
    assert vlog["extraction_status"] == "ERROR"
    assert vlog["error_kind"] == "HTTP_ERROR"

    # 2) Vendor tightens timeout from 10s to 5s (5000ms < 5400ms effective_ack_ms!)
    tightened_html = HTML_GITHUB_WEBHOOKS.replace("10 seconds", "5 seconds")
    mock_platform_docs(
        direct_vm,
        r".*docs\.github\.com/en/webhooks.*",
        tightened_html,
        {
            "status": "OK",
            "ack_timeout_seconds": 5,
            "auto_retry": False,
            "max_retries": 0,
            "timeout_quote": (
                "For example, if your server is down or takes longer than 5 seconds "
                "to respond, GitHub will record the delivery as a failure."
            ),
            "retry_quote": "GitHub does not automatically redeliver failed deliveries.",
        },
    )
    drift_verdict = contract.audit_live_drift(pid)
    assert drift_verdict == "ACK_DEADLINE_EXCEEDED"
    assert contract.get_pact(pid)["status"] == "DRIFT_SUSPENDED"
    assert contract.is_pact_active(pid) is False
    assert contract.is_pact_verified(pid) is False


def test_bounded_unclear_streak_halts_after_three_inconclusive_attempts(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    pid = contract.propose_pact(
        "okta",
        "okta-provisioner",
        addr_hex(direct_bob),
        500,
        10,
        0,
        False,
    )
    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*developer\.okta\.com.*",
        {"status": 200, "body": "<html><body><p>General overview page without numbers or webhook limits.</p></body></html>"},
    )
    direct_vm.mock_llm(
        r".*Extract the default webhook HTTP delivery policy.*",
        llm_str(
            {
                "status": "UNCLEAR",
                "ack_timeout_seconds": 0,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": "",
                "retry_quote": "",
            }
        ),
    )

    assert contract.evaluate_pact(pid) == "UNCLEAR"
    assert contract.get_pact(pid)["status"] == "PROPOSED"
    assert contract.get_pact(pid)["unclear_streak"] == 1

    assert contract.evaluate_pact(pid) == "UNCLEAR"
    assert contract.get_pact(pid)["status"] == "PROPOSED"
    assert contract.get_pact(pid)["unclear_streak"] == 2

    assert contract.evaluate_pact(pid) == "UNCLEAR"
    assert contract.get_pact(pid)["status"] == "HALTED_UNCLEAR"
    assert contract.get_pact(pid)["unclear_streak"] == 3

    with direct_vm.expect_revert("evaluate_pact requires status PROPOSED"):
        contract.evaluate_pact(pid)


def test_access_control_self_sign_prevention_and_cancellation_guards(
    direct_vm, direct_deploy, direct_alice, direct_bob, direct_charlie
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # Reject self-countersigning (operator == owner)
    with direct_vm.expect_revert("operator_addr must differ from pact owner"):
        contract.propose_pact(
            "slack", "self-deal-attempt", addr_hex(direct_alice), 500, 10, 1, False
        )

    # Reject zero address
    with direct_vm.expect_revert("operator_addr cannot be the zero address"):
        contract.propose_pact(
            "slack",
            "zero-op",
            "0x0000000000000000000000000000000000000000",
            500,
            10,
            1,
            False,
        )

    # Reject bool smuggled as int in numeric SLO arguments
    with direct_vm.expect_revert("p99_ack_ms must be an int"):
        contract.propose_pact(
            "slack", "bool-ack", addr_hex(direct_bob), True, 10, 1, False
        )

    pid = contract.propose_pact(
        "slack", "team-sync", addr_hex(direct_bob), 500, 10, 1, False
    )

    # Stranger (Charlie) cannot evaluate, cancel, or activate
    direct_vm.sender = direct_charlie
    with direct_vm.expect_revert("only pact owner or operator may evaluate"):
        contract.evaluate_pact(pid)
    with direct_vm.expect_revert("only pact owner may cancel_pact"):
        contract.cancel_pact(pid)

    # Owner cancels pact; cancelled pact rejects evaluation and double cancellation
    direct_vm.sender = direct_alice
    assert contract.cancel_pact(pid) == "CANCELLED"
    with direct_vm.expect_revert("pact is already CANCELLED"):
        contract.cancel_pact(pid)
    with direct_vm.expect_revert("evaluate_pact requires status PROPOSED"):
        contract.evaluate_pact(pid)


def test_byzantine_leader_attacks_and_cross_quote_semantic_equivalence(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    pid = contract.propose_pact(
        "slack", "sec-events", addr_hex(direct_bob), 1000, 10, 2, False
    )
    mock_platform_docs(
        direct_vm,
        r".*api\.slack\.com/apis/events-api.*",
        HTML_SLACK_EVENTS,
        {
            "status": "OK",
            "ack_timeout_seconds": 3,
            "auto_retry": True,
            "max_retries": 3,
            "timeout_quote": (
                "Your app should respond to the event request with an HTTP 2xx "
                "within three seconds."
            ),
            "retry_quote": (
                "After a failure, we'll retry three times, backing off exponentially."
            ),
        },
    )
    assert contract.evaluate_pact(pid) == "COMPLIANT"
    assert direct_vm.run_validator() is True

    # 1) Honest leader quotes the SECOND valid timeout sentence on Slack's page -> ACCEPTED!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 3,
                "auto_retry": True,
                "max_retries": 3,
                "timeout_quote": (
                    "Your server took longer than 3 seconds to respond to the "
                    "previous event delivery attempt."
                ),
                "retry_quote": (
                    "After a failure, we'll retry three times, backing off exponentially."
                ),
            }
        )
        is True
    )

    # 2) Non-dict, missing key, or extra key rejected
    assert direct_vm.run_validator(leader_result=["not", "a", "dict"]) is False
    assert direct_vm.run_validator(leader_result={"status": "UNCLEAR"}) is False
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 3,
                "auto_retry": True,
                "max_retries": 3,
                "timeout_quote": (
                    "Your server took longer than 3 seconds to respond to the "
                    "previous event delivery attempt."
                ),
                "retry_quote": (
                    "After a failure, we'll retry three times, backing off exponentially."
                ),
                "extra": 1,
            }
        )
        is False
    )

    # 3) Type confusion: bool True for int 1, or int 1 for bool True -> REJECTED!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": True,
                "auto_retry": True,
                "max_retries": 3,
                "timeout_quote": "Your server took longer than 3 seconds to respond",
                "retry_quote": "After a failure, we'll retry three times",
            }
        )
        is False
    )
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 3,
                "auto_retry": 1,
                "max_retries": 3,
                "timeout_quote": "Your server took longer than 3 seconds to respond",
                "retry_quote": "After a failure, we'll retry three times",
            }
        )
        is False
    )

    # 4) Byzantine censorship: leader claims UNCLEAR or ERROR when page is 200 OK -> REJECTED!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "UNCLEAR",
                "error_kind": "",
                "ack_timeout_seconds": 0,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": "",
                "retry_quote": "",
            }
        )
        is False
    )
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "ERROR",
                "error_kind": "HTTP_ERROR",
                "ack_timeout_seconds": 0,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": "",
                "retry_quote": "",
            }
        )
        is False
    )

    # 5) Fabricated quote or altered number -> REJECTED!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 10,
                "auto_retry": True,
                "max_retries": 3,
                "timeout_quote": (
                    "Your server took longer than 10 seconds to respond to the "
                    "previous event delivery attempt."
                ),
                "retry_quote": (
                    "After a failure, we'll retry three times, backing off exponentially."
                ),
            }
        )
        is False
    )


def test_sanity_interval_distractor_and_prompt_isolation_against_injection(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    # Ensure consumer_tag never enters the LLM prompt and interval '30-second' cannot spoof retries=30
    pid = contract.propose_pact(
        "sanity",
        "distinct-sentinel-tag-98765",
        addr_hex(direct_bob),
        5000,
        10,
        2,
        False,
    )

    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*sanity\.io/docs/webhooks.*",
        {"status": 200, "body": HTML_SANITY_WEBHOOKS},
    )

    # Multi-line prompt MUST NOT contain consumer_tag OR leaked Tailwind class '[&>li:not(:last-child)]'
    direct_vm.mock_llm(
        r"(?s)^(?!.*distinct-sentinel-tag-98765)(?!.*last-child).*Extract the default webhook HTTP delivery policy.*",
        llm_str(
            {
                "status": "OK",
                "ack_timeout_seconds": 30,
                "auto_retry": True,
                "max_retries": 2,
                "timeout_quote": "A webhook request will time out after 30 seconds.",
                "retry_quote": (
                    "We will retry sending a webhook request twice, with a 30-second "
                    "interval between each attempt."
                ),
            }
        ),
    )

    assert contract.evaluate_pact(pid) == "COMPLIANT"
    assert direct_vm.run_validator() is True

    # Leader tries to claim the 30-second interval is max_retries=30 -> REJECTED by grounding!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 30,
                "auto_retry": True,
                "max_retries": 30,
                "timeout_quote": "A webhook request will time out after 30 seconds.",
                "retry_quote": (
                    "We will retry sending a webhook request twice, with a 30-second "
                    "interval between each attempt."
                ),
            }
        )
        is False
    )

    # Leader tries to use the backoff interval sentence (no timeout/respond cue) as timeout_quote -> REJECTED!
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "OK",
                "error_kind": "",
                "ack_timeout_seconds": 30,
                "auto_retry": True,
                "max_retries": 2,
                "timeout_quote": (
                    "We will retry sending a webhook request twice, with a 30-second "
                    "interval between each attempt."
                ),
                "retry_quote": (
                    "We will retry sending a webhook request twice, with a 30-second "
                    "interval between each attempt."
                ),
            }
        )
        is False
    )


def test_at_least_once_phrase_cannot_spoof_single_retry_grounding(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    pid = contract.propose_pact(
        "sanity", "cms-consumer", addr_hex(direct_bob), 5000, 10, 1, False
    )
    mock_platform_docs(
        direct_vm,
        r".*sanity\.io/docs/webhooks.*",
        HTML_SANITY_WEBHOOKS,
        {
            "status": "OK",
            "ack_timeout_seconds": 30,
            "auto_retry": True,
            "max_retries": 1,
            "timeout_quote": "A webhook request will time out after 30 seconds.",
            "retry_quote": (
                "Because webhooks will sometimes be retried, and our system has "
                "at-least-once delivery."
            ),
        },
    )
    # Must fall back to UNCLEAR because 'at-least-once' does NOT state max_retries == 1
    assert contract.evaluate_pact(pid) == "UNCLEAR"
    assert direct_vm.run_validator() is True


def test_non_zero_smuggled_fields_in_unclear_and_error_rejected_by_validator(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    pid = contract.propose_pact(
        "github", "gh-hook-worker", addr_hex(direct_bob), 500, 10, 0, False
    )
    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*docs\.github\.com.*",
        {"status": 502, "body": "Bad Gateway"},
    )
    assert contract.evaluate_pact(pid) == "UNCLEAR"
    assert direct_vm.run_validator() is True

    # Smuggled timeout or quote inside ERROR payload must be rejected
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "ERROR",
                "error_kind": "HTTP_ERROR",
                "ack_timeout_seconds": 10,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": "",
                "retry_quote": "",
            }
        )
        is False
    )
    assert (
        direct_vm.run_validator(
            leader_result={
                "status": "ERROR",
                "error_kind": "UNKNOWN_KIND",
                "ack_timeout_seconds": 0,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": "",
                "retry_quote": "",
            }
        )
        is False
    )


def test_deep_long_page_excerpt_windowing_and_empty_shell_handling(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    filler = "Authentication setup and payload verification sample documentation. " * 400
    deep_html = (
        f"<html><body><p>{filler}</p>"
        "<h2>Timeout and retry</h2>"
        "<p>When Okta calls your external service, it enforces a default timeout "
        "of three seconds. Okta attempts at most one retry.</p>"
        "</body></html>"
    )
    pid = contract.propose_pact(
        "okta", "deep-okta-worker", addr_hex(direct_bob), 1200, 20, 1, False
    )
    mock_platform_docs(
        direct_vm,
        r".*developer\.okta\.com.*",
        deep_html,
        {
            "status": "OK",
            "ack_timeout_seconds": 3,
            "auto_retry": True,
            "max_retries": 1,
            "timeout_quote": (
                "When Okta calls your external service, it enforces a default "
                "timeout of three seconds."
            ),
            "retry_quote": "Okta attempts at most one retry.",
        },
    )
    assert contract.evaluate_pact(pid) == "COMPLIANT"
    assert direct_vm.run_validator() is True

    # Empty SPA shell (< 40 visible chars) returns UNCLEAR via EMPTY_BODY without calling LLM
    pid_empty = contract.propose_pact(
        "okta", "empty-shell-check", addr_hex(direct_bob), 1200, 20, 1, False
    )
    direct_vm.clear_mocks()
    direct_vm.mock_web(
        r".*developer\.okta\.com.*",
        {"status": 200, "body": "<html><body><div id='root'></div></body></html>"},
    )
    direct_vm._strict_mock_mode = True
    assert contract.evaluate_pact(pid_empty) == "UNCLEAR"
    assert direct_vm.run_validator() is True
    vlog = contract.get_verification(contract.get_verification_count())
    assert vlog["extraction_status"] == "ERROR"
    assert vlog["error_kind"] == "EMPTY_BODY"


def test_live_canonical_upstream_urls_end_to_end_smoke(
    direct_vm, direct_deploy, direct_alice, direct_bob
):
    import urllib.error
    import urllib.request

    live_expectations = [
        (
            "github",
            "https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries",
            {
                "status": "OK",
                "ack_timeout_seconds": 10,
                "auto_retry": False,
                "max_retries": 0,
                "timeout_quote": (
                    "For example, if your server is down or takes longer than "
                    "10 seconds to respond, GitHub will record the delivery as a failure."
                ),
                "retry_quote": "GitHub does not automatically redeliver failed deliveries.",
            },
            1500,
            20,
            0,
            False,
        ),
        (
            "okta",
            "https://developer.okta.com/docs/concepts/event-hooks/",
            {
                "status": "OK",
                "ack_timeout_seconds": 3,
                "auto_retry": True,
                "max_retries": 1,
                "timeout_quote": (
                    "When Okta calls your external service, it enforces a default "
                    "timeout of three seconds."
                ),
                "retry_quote": "Okta attempts at most one retry.",
            },
            1500,
            20,
            1,
            False,
        ),
        (
            "sanity",
            "https://www.sanity.io/docs/webhooks",
            {
                "status": "OK",
                "ack_timeout_seconds": 30,
                "auto_retry": True,
                "max_retries": 2,
                "timeout_quote": "A webhook request will time out after 30 seconds.",
                "retry_quote": (
                    "We will retry sending a webhook request twice, with a "
                    "30-second interval between each attempt."
                ),
            },
            5000,
            20,
            2,
            False,
        ),
        (
            "slack",
            "https://api.slack.com/apis/events-api",
            {
                "status": "OK",
                "ack_timeout_seconds": 3,
                "auto_retry": True,
                "max_retries": 3,
                "timeout_quote": (
                    "Your app should respond to the event request with an HTTP 2xx "
                    "within three seconds."
                ),
                "retry_quote": (
                    "After a failure, we'll retry three times, backing off exponentially."
                ),
            },
            1500,
            20,
            3,
            False,
        ),
    ]

    direct_vm.sender = direct_alice
    contract = direct_deploy("contracts/hookpact.py")

    for slug, url, expected_llm, p99, hr, req_r, replay in live_expectations:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ""})
            raw_bytes = urllib.request.urlopen(req, timeout=12).read()
        except urllib.error.URLError as exc:
            pytest.skip(f"Live network unavailable for smoke test ({slug}): {exc}")

        raw_html = raw_bytes.decode("utf-8", errors="replace")
        direct_vm.sender = direct_alice
        pid = contract.propose_pact(
            slug, f"live-{slug}-smoke", addr_hex(direct_bob), p99, hr, req_r, replay
        )
        mock_platform_docs(direct_vm, re.escape(url), raw_html, expected_llm)
        assert contract.evaluate_pact(pid) == "COMPLIANT"
        assert direct_vm.run_validator() is True
        direct_vm.sender = direct_bob
        assert contract.activate_pact(pid) == "ACTIVE"
        assert contract.is_pact_active(pid) is True
