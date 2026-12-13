import difflib
import json
import re
from dataclasses import dataclass
from typing import Any, Optional, Set
from authdiff.engine import ReplayBundle

@dataclass
class AnalysisResult:
    endpoint: str
    method: str
    victim_status: int
    attacker_status: int
    unauth_status: int
    similarity: float
    verdict: str
    notes: str

def _strip_ignored_keys(obj: Any, ignore_keys: Set[str]) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_ignored_keys(v, ignore_keys)
            for k, v in obj.items()
            if k not in ignore_keys
        }
    if isinstance(obj, list):
        return [_strip_ignored_keys(item, ignore_keys) for item in obj]
    return obj

def normalize_body(text: str, ignore_keys: Optional[Set[str]] = None) -> str:
    try:
        data = json.loads(text)
        if ignore_keys:
            data = _strip_ignored_keys(data, ignore_keys)
        return json.dumps(data, sort_keys=True)
    except Exception:
        return re.sub(r"\s+", " ", text).strip()

def calculate_similarity(
    body_a: str, body_b: str, ignore_keys: Optional[Set[str]] = None
) -> float:
    norm_a = normalize_body(body_a, ignore_keys=ignore_keys)
    norm_b = normalize_body(body_b, ignore_keys=ignore_keys)
    if not norm_a and not norm_b:
        return 1.0
    return round(difflib.SequenceMatcher(None, norm_a, norm_b).ratio(), 3)

def evaluate_bundle(
    bundle: ReplayBundle, ignore_keys: Optional[Set[str]] = None
) -> AnalysisResult:
    sim = calculate_similarity(
        bundle.victim_body, bundle.attacker_body, ignore_keys=ignore_keys
    )

    if bundle.victim_status in (200, 201) and bundle.unauth_status in (200, 201):
        unauth_sim = calculate_similarity(
            bundle.victim_body, bundle.unauth_body, ignore_keys=ignore_keys
        )
        if unauth_sim > 0.85:
            return AnalysisResult(
                bundle.endpoint, bundle.method, bundle.victim_status,
                bundle.attacker_status, bundle.unauth_status, sim,
                "BROKEN_AUTH_PUBLIC", "Endpoint accessible without any authentication"
            )

    if bundle.victim_status in (200, 201) and bundle.attacker_status in (200, 201):
        if sim >= 0.85:
            verdict = "HIGH_CONFIDENCE_IDOR"
            notes = "Attacker received nearly identical payload to Victim"
        elif sim >= 0.45:
            verdict = "POTENTIAL_IDOR"
            notes = "Partial payload overlap — verify sensitive fields manually"
        else:
            verdict = "SAFE_SCOPED_DATA"
            notes = "200 OK returned, but data differs significantly (likely user-scoped)"
    elif bundle.attacker_status in (401, 403, 404):
        verdict = "PROTECTED"
        notes = f"Access properly denied with HTTP {bundle.attacker_status}"
    else:
        verdict = "INCONCLUSIVE"
        notes = f"Unexpected status pattern ({bundle.victim_status} vs {bundle.attacker_status})"

    return AnalysisResult(
        bundle.endpoint, bundle.method, bundle.victim_status,
        bundle.attacker_status, bundle.unauth_status, sim, verdict, notes
    )
