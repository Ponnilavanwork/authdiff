import yaml
from dataclasses import dataclass
from typing import Dict, Optional

@dataclass
class ParsedRequest:
    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[str] = None

def parse_raw_request(file_path: str, scheme: str = "https") -> ParsedRequest:
    with open(file_path, "r", encoding="utf-8") as f:
        raw = f.read().replace("\r\n", "\n")

    if "\n\n" in raw:
        head_part, body = raw.split("\n\n", 1)
    else:
        head_part, body = raw, None

    lines = [line.strip() for line in head_part.splitlines() if line.strip()]
    method, path, _ = lines[0].split(" ", 2)

    headers: Dict[str, str] = {}
    host = ""
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip()
            val = v.strip()
            if key.lower() == "host":
                host = val
            elif key.lower() not in ("content-length", "connection"):
                headers[key] = val

    url = path if path.startswith("http") else f"{scheme}://{host}{path}"
    clean_body = body.strip() if body and body.strip() else None
    return ParsedRequest(method=method.upper(), url=url, headers=headers, body=clean_body)

def load_profiles(yaml_path: str) -> dict:
    with open(yaml_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}
