from authdiff.engine import ReplayBundle
from authdiff.analyzer import evaluate_bundle, calculate_similarity

def test_high_confidence_idor():
    bundle = ReplayBundle(
        endpoint="https://api.example.com/v1/users/101/profile",
        method="GET",
        victim_status=200,
        victim_body='{"id": 101, "email": "alice@example.com", "ssn": "123-45-6789"}',
        attacker_status=200,
        attacker_body='{"id": 101, "email": "alice@example.com", "ssn": "123-45-6789"}',
        unauth_status=401,
        unauth_body='{"error": "Unauthorized"}',
    )
    result = evaluate_bundle(bundle)
    assert result.verdict == "HIGH_CONFIDENCE_IDOR"
    assert result.similarity == 1.0

def test_broken_auth_public():
    bundle = ReplayBundle(
        endpoint="https://api.example.com/v1/export",
        method="GET",
        victim_status=200,
        victim_body='{"records": [1, 2, 3]}',
        attacker_status=200,
        attacker_body='{"records": [1, 2, 3]}',
        unauth_status=200,
        unauth_body='{"records": [1, 2, 3]}',
    )
    result = evaluate_bundle(bundle)
    assert result.verdict == "BROKEN_AUTH_PUBLIC"

def test_safe_scoped_data():
    bundle = ReplayBundle(
        endpoint="https://api.example.com/v1/me",
        method="GET",
        victim_status=200,
        victim_body='{"account_id": 9001, "owner": "alice@corp.internal", "api_keys": ["sk_live_99a8b7c6d5e4", "sk_live_112233445566"], "billing_address": "742 Evergreen Terrace"}',
        attacker_status=200,
        attacker_body='{"status": "limited", "items": []}',
        unauth_status=401,
        unauth_body='{"error": "Unauthorized"}',
    )
    result = evaluate_bundle(bundle)
    assert result.verdict == "SAFE_SCOPED_DATA"

def test_protected_endpoint():
    bundle = ReplayBundle(
        endpoint="https://api.example.com/v1/admin/settings",
        method="GET",
        victim_status=200,
        victim_body='{"debug": true}',
        attacker_status=403,
        attacker_body='{"error": "Forbidden"}',
        unauth_status=401,
        unauth_body='{"error": "Unauthorized"}',
    )
    result = evaluate_bundle(bundle)
    assert result.verdict == "PROTECTED"

def test_json_key_order_normalization():
    body_a = '{"b": 2, "a": 1}'
    body_b = '{"a": 1, "b": 2}'
    assert calculate_similarity(body_a, body_b) == 1.0

def test_ignore_dynamic_json_keys():
    victim_json = '{"user_id": 42, "email": "vip@corp.com", "meta": {"request_id": "req-111", "timestamp": 1700001}}'
    attacker_json = '{"user_id": 42, "email": "vip@corp.com", "meta": {"request_id": "req-999", "timestamp": 1700099}}'
    assert calculate_similarity(victim_json, attacker_json, ignore_keys={"request_id", "timestamp"}) == 1.0
