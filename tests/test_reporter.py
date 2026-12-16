import json
from authdiff.analyzer import AnalysisResult
from authdiff.reporter import export_report

SAMPLE = [
    AnalysisResult("https://api.example.com/v1/users/1", "GET", 200, 200, 401, 0.98, "HIGH_CONFIDENCE_IDOR", "Payload leak")
]

def test_export_json(tmp_path):
    out = tmp_path / "report.json"
    export_report(SAMPLE, str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["total"] == 1
    assert data["findings"][0]["verdict"] == "HIGH_CONFIDENCE_IDOR"

def test_export_markdown(tmp_path):
    out = tmp_path / "report.md"
    export_report(SAMPLE, str(out))
    text = out.read_text(encoding="utf-8")
    assert "| GET | `https://api.example.com/v1/users/1` |" in text
    assert "**HIGH_CONFIDENCE_IDOR**" in text
