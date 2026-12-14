import base64
from authdiff.parser import parse_request_dir, parse_burp_xml

def test_parse_request_dir(tmp_path):
    (tmp_path / "01_user.txt").write_text("GET /api/user/1 HTTP/1.1\nHost: example.com\n\n")
    (tmp_path / "02_order.req").write_text("POST /api/order HTTP/1.1\nHost: example.com\n\n{\"id\":9}")
    (tmp_path / "notes.md").write_text("ignore me")
    reqs = parse_request_dir(str(tmp_path))
    assert len(reqs) == 2
    assert reqs[0].url == "https://example.com/api/user/1"
    assert reqs[1].method == "POST" and reqs[1].body == '{"id":9}'

def test_parse_burp_xml_base64(tmp_path):
    raw_http = "GET /v1/profile?id=55 HTTP/1.1\r\nHost: target.local\r\n\r\n"
    b64 = base64.b64encode(raw_http.encode()).decode()
    xml_data = f'<items><item><url>http://target.local/v1/profile?id=55</url><request base64="true">{b64}</request></item></items>'
    xml_file = tmp_path / "burp_export.xml"
    xml_file.write_text(xml_data)
    reqs = parse_burp_xml(str(xml_file))
    assert len(reqs) == 1
    assert reqs[0].url == "http://target.local/v1/profile?id=55"
