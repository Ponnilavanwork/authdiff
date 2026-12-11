import httpx
from dataclasses import dataclass
from typing import Dict
from authdiff.parser import ParsedRequest

@dataclass
class ReplayBundle:
    endpoint: str
    method: str
    victim_status: int
    victim_body: str
    attacker_status: int
    attacker_body: str
    unauth_status: int
    unauth_body: str

def _strip_auth_headers(headers: Dict[str, str]) -> Dict[str, str]:
    auth_keys = {"authorization", "cookie", "x-api-key", "x-auth-token"}
    return {k: v for k, v in headers.items() if k.lower() not in auth_keys}

def execute_replays(
    req: ParsedRequest,
    victim_auth: Dict[str, str],
    attacker_auth: Dict[str, str],
    timeout: float = 10.0,
) -> ReplayBundle:
    clean_headers = _strip_auth_headers(req.headers)

    with httpx.Client(timeout=timeout, verify=False, follow_redirects=False) as client:
        res_victim = client.request(
            req.method, req.url, headers={**clean_headers, **victim_auth}, content=req.body
        )
        res_attacker = client.request(
            req.method, req.url, headers={**clean_headers, **attacker_auth}, content=req.body
        )
        res_unauth = client.request(
            req.method, req.url, headers=clean_headers, content=req.body
        )

    return ReplayBundle(
        endpoint=req.url,
        method=req.method,
        victim_status=res_victim.status_code,
        victim_body=res_victim.text,
        attacker_status=res_attacker.status_code,
        attacker_body=res_attacker.text,
        unauth_status=res_unauth.status_code,
        unauth_body=res_unauth.text,
    )
