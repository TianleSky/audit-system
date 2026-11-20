from core.intent import normalize_vuln_types, pre_parse


def test_normalize_vuln_types_semicolon_string():
    assert normalize_vuln_types("sqli；idor; xss") == ["sqli", "idor", "xss"]


def test_pre_parse_vuln_types():
    intent = pre_parse("audit /tmp/demo vuln_types: sqli；idor")
    assert intent.vuln_types == ["sqli", "idor"]


def test_empty_vuln_types_means_default():
    assert normalize_vuln_types("") == []
