import base64
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional
import yaml

@dataclass
class ParsedRequest:
    method: str
    url: str
    headers: Dict[str, str]
    body: Optional[str] = None

def parse_raw_text(raw: str, scheme: str = "https") -> ParsedRequest:
    raw = raw.replace("\r\n", "\n")
    head_part, body = raw.split("\n\n", 1) if "\n\n" in raw else (raw, None)
    lines = [line.strip() for line in head_part.splitlines() if line.strip()]
    method, path, _ = lines[0].split(" ", 2)
    headers: Dict[str, str] = {}
    host = ""
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            key, val = k.strip(), v.strip()
            if key.lower() == "host":
                host = val
            elif key.lower() not in ("content-length", "connection"):
                headers[key] = val
    url = path if path.startswith("http") else f"{scheme}://{host}{path}"
    clean_body = body.strip() if body and body.strip() else None
    return ParsedRequest(method=method.upper(), url=url, headers=headers, body=clean_body)

def parse_raw_request(file_path: str, scheme: str = "https") -> ParsedRequest:
    raw = Path(file_path).read_text(encoding="utf-8")
    return parse_raw_text(raw, scheme=scheme)

def parse_request_dir(dir_path: str, scheme: str = "https") -> List[ParsedRequest]:
    requests: List[ParsedRequest] = []
    for path in sorted(Path(dir_path).iterdir()):
        if path.is_file() and path.suffix.lower() in (".txt", ".req"):
            requests.append(parse_raw_request(str(path), scheme=scheme))
    return requests

def parse_burp_xml(xml_path: str, scheme: str = "https") -> List[ParsedRequest]:
    tree = ET.parse(xml_path)
    requests: List[ParsedRequest] = []
    for item in tree.getroot().findall(".//item"):
        req_el = item.find("request")
        if req_el is None or not req_el.text:
            continue
        raw_bytes = base64.b64decode(req_el.text.strip()) if req_el.get("base64") == "true" else req_el.text.encode("utf-8")
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        url_el = item.find("url")
        item_scheme = url_el.text.split("://", 1)[0] if (url_el is not None and url_el.text and "://" in url_el.text) else scheme
        requests.append(parse_raw_text(raw_text, scheme=item_scheme))
    return requests

def load_profiles(yaml_path: str) -> dict:
    with open(yaml_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}
