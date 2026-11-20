"""core.intent 单元测试。"""

from core.intent import pre_parse


class TestPreParseGatewayAuth:
    """pre_parse may write gateway_auth, but it must not derive interface auth."""

    def test_no_auth_keyword_sets_unauthenticated(self):
        intent = pre_parse("审计本地项目 /tmp/demo，不鉴权")
        assert intent.gateway_auth == "unauthenticated"
        assert intent.has_auth is False

    def test_auth_keyword_sets_authenticated(self):
        intent = pre_parse("审计 https://git.example.com/app.git，需要鉴权/登录")
        assert intent.gateway_auth == "authenticated"
        assert intent.has_auth is False

    def test_default_unknown_when_no_auth_keywords(self):
        intent = pre_parse("审计 /tmp/demo 项目")
        assert intent.gateway_auth == "unknown"
        assert intent.has_auth is False
