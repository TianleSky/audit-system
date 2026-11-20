"""跨服务边界验证深度改造 — 单元测试。

覆盖:
- 指纹三条件 AND(命中/各类不命中,含 invoices 式零身份注入)
- resolve_availability 四态(source_available / unknown)
- Enricher 轨道B 注入 depth=-1 blocks + boundary_status;预算截断;全失败 unknown
- review 硬折算(authz+unknown+high → medium;非授权/非 unknown 不受影响)
- 沙箱白名单(cross-service/ 虚拟前缀只读、拒绝越界)
- finding 落库参数与 upsert SQL 携带 boundary_status
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from core.config import AgentConfig
from core.cross_service import (
    AUTHZ_VULN_TYPES,
    CrossServiceEnricher,
    GroupSyncResult,
    feign_boundary_fingerprint,
)
from core.feign_resolver import resolve_availability, scan_feign_clients
from core.source_context import EndpointSourceContext, SourceBlock

# ── 指纹 ──

_HANDLER_FEIGN_IDENTITY = """
@RestController
public class CouponController {
    @Autowired
    private CouponClient couponClient;

    @GetMapping("/coupons/{couponId}")
    public Resp getCoupon(@PathVariable Long couponId) {
        CouponQueryDTO dto = new CouponQueryDTO();
        dto.setUserId(loginAccount.getId());
        dto.setCouponId(couponId);
        return couponClient.queryCoupon(dto);
    }
}
"""

_HANDLER_FEIGN_NO_IDENTITY = """
public class InvoiceController {
    private InvoiceClient invoiceClient;

    public Resp openInvoice(@RequestBody InvoiceReq req) {
        return invoiceClient.open(req);
    }
}
"""

_HANDLER_PLAIN = """
public class UserController {
    public Resp getUser(@PathVariable Long id) {
        return userService.get(id);
    }
}
"""


def _ctx(source: str) -> EndpointSourceContext:
    return EndpointSourceContext(
        status="ready",
        origin="gitnexus",
        handler=SourceBlock(kind="handler", depth=0, name="handler", content=source),
    )


class TestFingerprint:
    def test_hit_authz_feign_identity(self):
        assert feign_boundary_fingerprint(
            _ctx(_HANDLER_FEIGN_IDENTITY), list(AUTHZ_VULN_TYPES),
        ) is True

    def test_miss_when_no_authz_types(self):
        assert feign_boundary_fingerprint(
            _ctx(_HANDLER_FEIGN_IDENTITY), ["sqli", "xss"],
        ) is False

    def test_none_types_skips_type_gate(self):
        # 任务未限定类型(None)=全目录含授权类 → 仍可命中
        assert feign_boundary_fingerprint(_ctx(_HANDLER_FEIGN_IDENTITY), None) is True

    def test_miss_invoices_zero_identity_injection(self):
        # invoices 场景: Feign 转发但无服务端身份注入 → 不触发(保持原结论)
        assert feign_boundary_fingerprint(
            _ctx(_HANDLER_FEIGN_NO_IDENTITY), list(AUTHZ_VULN_TYPES),
        ) is False

    def test_miss_without_feign(self):
        assert feign_boundary_fingerprint(
            _ctx(_HANDLER_PLAIN), list(AUTHZ_VULN_TYPES),
        ) is False


# ── resolver 四态 ──


class TestResolveAvailability:
    def test_source_available_via_sibling_dir(self, tmp_path: Path):
        main = tmp_path / "saos-mall"
        main.mkdir()
        (tmp_path / "mall-promotion").mkdir()
        avail = resolve_availability(str(main), "Mall-Promotion")
        assert avail["mode"] == "source_available"
        assert Path(avail["downstream_repo"]).name == "mall-promotion"

    def test_unknown_when_nothing_available(self, tmp_path: Path, monkeypatch):
        main = tmp_path / "saos-mall"
        main.mkdir()
        # 屏蔽 ~/.m2 / gradle 搜索,保证 unknown 分支可复现
        import core.feign_resolver as fr
        monkeypatch.setattr(fr, "_find_apimodel_jar", lambda svc: None)
        avail = resolve_availability(str(main), "mall-order")
        assert avail["mode"] == "unknown"

    def test_scan_feign_clients(self, tmp_path: Path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "CouponClient.java").write_text(
            '@FeignClient(value = "coupon-service")\n'
            "public interface CouponClient { Resp queryCoupon(CouponQueryDTO dto); }\n",
            encoding="utf-8",
        )
        clients = scan_feign_clients(str(tmp_path))
        assert len(clients) == 1
        assert clients[0]["service_name"] == "coupon-service"
        assert clients[0]["client_class"] == "CouponClient"
        assert clients[0]["resolved"] is True


# ── Enricher 轨道B ──


_IMPL_SOURCE = """
package com.mall.coupon.impl;

public class CouponApiImpl implements CouponClient {
    public Resp queryCoupon(CouponQueryDTO dto) {
        CouponExample example = new CouponExample();
        example.andEqualTo("accountId", dto.getUserId());
        example.andEqualTo("couponId", dto.getCouponId());
        return couponMapper.selectByExample(example);
    }
}
"""


def _make_repos(tmp_path: Path) -> Path:
    main = tmp_path / "saos-mall"
    main.mkdir()
    down = tmp_path / "coupon-service" / "src"
    down.mkdir(parents=True)
    (down / "CouponApiImpl.java").write_text(_IMPL_SOURCE, encoding="utf-8")
    return main


def _enricher(repo: Path, cfg: AgentConfig | None = None) -> CrossServiceEnricher:
    gr = GroupSyncResult(feign_clients=[{
        "service_name": "coupon-service",
        "client_class": "CouponClient",
        "file_path": "src/CouponClient.java",
        "resolved": True,
    }])
    return CrossServiceEnricher(gr, str(repo), config=cfg)


class TestEnricherTrackB:
    def test_injects_downstream_blocks(self, tmp_path: Path):
        repo = _make_repos(tmp_path)
        ctx = _ctx(_HANDLER_FEIGN_IDENTITY)
        out = asyncio.run(_enricher(repo).enrich(ctx))
        assert out.boundary_status == "linked_verified"
        downstream = [b for b in out.blocks if b.depth == -1]
        assert downstream, "应注入 depth=-1 下游材料"
        assert any("CouponApiImpl" in b.name for b in downstream)
        assert any("cross-service/" in b.file_path for b in downstream)
        assert "cross_service_downstream" in out.boundaries

    def test_unknown_when_downstream_missing(self, tmp_path: Path, monkeypatch):
        main = tmp_path / "saos-mall"
        main.mkdir()
        import core.feign_resolver as fr
        monkeypatch.setattr(fr, "_find_apimodel_jar", lambda svc: None)
        ctx = _ctx(_HANDLER_FEIGN_IDENTITY)
        out = asyncio.run(_enricher(main).enrich(ctx))
        assert out.boundary_status == "unknown"
        assert not [b for b in out.blocks if b.depth == -1]

    def test_budget_truncation(self, tmp_path: Path):
        repo = _make_repos(tmp_path)
        cfg = AgentConfig(cross_service_downstream_budget_chars=50)
        ctx = _ctx(_HANDLER_FEIGN_IDENTITY)
        out = asyncio.run(_enricher(repo, cfg).enrich(ctx))
        # 预算过小时要么注入受限,要么标记截断原因,且绝不抛异常
        assert any(r.startswith("cross_service:") for r in out.truncated_reasons) or \
            sum(b.char_count for b in out.blocks if b.depth == -1) <= 50

    def test_scanview_format_contains_boundary_note(self, tmp_path: Path):
        repo = _make_repos(tmp_path)
        ctx = _ctx(_HANDLER_FEIGN_IDENTITY)
        out = asyncio.run(_enricher(repo).enrich(ctx))
        view = out.enrich_for_types(["idor"])
        assert "Cross-service Boundary" in view.format()


# ── review 硬折算 ──


class _FakeResult:
    def __init__(self, rows=None):
        self._rows = rows or []

    def mappings(self):
        return self

    def all(self):
        return []

    def first(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return self._rows


class _FakeSession:
    """按 SQL 分发的假 session,记录 UPDATE vulnerabilities 的最终参数。"""

    def __init__(self, vuln_row):
        self.vuln_row = vuln_row  # (id, severity, final_severity, boundary_status)
        self.update_params: list[dict] = []
        self.update_sets: list[str] = []

    async def execute(self, stmt, params=None):
        sql = str(stmt)
        up = sql.strip().upper()
        if "blackboard_facts" in sql:
            return _FakeResult()
        if "boundary_status" in sql and up.startswith("SELECT"):
            return _FakeResult([self.vuln_row])
        if up.startswith("UPDATE VULNERABILITIES"):
            self.update_params.append(dict(params or {}))
            self.update_sets.append(sql)
            return _FakeResult()
        if "SELECT endpoint_id" in sql:
            return _FakeResult()
        return _FakeResult()


class _FakeScope:
    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return self.session

    async def __aexit__(self, *a):
        return False


class _RR:
    def __init__(self, vuln_type="idor", severity="high"):
        self.target_type = "vuln"
        self.target_id = "v1"
        self.conclusion = "agree"
        self.evidence = []
        self.suggestion = ""
        self.suggested_severity = ""
        self.feedback = {}
        self.endpoint_id = 5
        self.original_conclusion = {
            "vuln_type": vuln_type, "severity": severity, "status": "open",
        }


async def _run_persist(monkeypatch, vuln_row, r):
    import orchestration.review as review_mod
    session = _FakeSession(vuln_row)
    monkeypatch.setattr(review_mod, "session_scope", lambda: _FakeScope(session))
    await review_mod.persist_vuln_reviews("t-x", [r])
    return session


class TestReviewHardDowngrade:
    @pytest.mark.asyncio
    async def test_authz_unknown_high_downgraded(self, monkeypatch):
        row = ("vuln-1", "high", None, "unknown")
        session = await _run_persist(monkeypatch, row, _RR("idor", "high"))
        assert session.update_params, "应写回 vulnerabilities"
        params = session.update_params[0]
        assert params.get("fsev") == "medium"
        assert "边界未验证自动降级" in params.get("risk_reason", "")

    @pytest.mark.asyncio
    async def test_non_authz_not_downgraded(self, monkeypatch):
        row = ("vuln-2", "high", None, "unknown")
        session = await _run_persist(monkeypatch, row, _RR("sqli", "high"))
        params = session.update_params[0]
        # confirmed_agree 保持原严重度
        assert params.get("fsev") == "high"

    @pytest.mark.asyncio
    async def test_linked_verified_not_downgraded(self, monkeypatch):
        row = ("vuln-3", "high", None, "linked_verified")
        session = await _run_persist(monkeypatch, row, _RR("idor", "high"))
        params = session.update_params[0]
        assert params.get("fsev") == "high"


# ── 沙箱白名单 ──


class TestSandbox:
    def test_cross_service_prefix_resolves(self, tmp_path: Path):
        from core.tools.file_tools import _safe_resolve
        repo = _make_repos(tmp_path)
        p = _safe_resolve(repo, "cross-service/coupon-service/src/CouponApiImpl.java")
        assert p is not None
        assert p.is_file()

    def test_cross_service_traversal_refused(self, tmp_path: Path):
        from core.tools.file_tools import _safe_resolve
        repo = _make_repos(tmp_path)
        p = _safe_resolve(repo, "cross-service/coupon-service/../../secret.txt")
        assert p is None

    def test_in_repo_path_still_works(self, tmp_path: Path):
        from core.tools.file_tools import _safe_resolve
        repo = _make_repos(tmp_path)
        (repo / "A.java").write_text("class A {}", encoding="utf-8")
        p = _safe_resolve(repo, "A.java")
        assert p is not None and p.name == "A.java"


# ── finding 落库 ──


class TestFindingPersistence:
    def test_finding_params_carry_boundary_status(self):
        from agents.endpoint_auditor import Finding, finding_to_params
        f = Finding(vuln_type="idor", severity="high", boundary_status="unknown")
        params = finding_to_params("t-1", 5, f)
        assert params["boundary_status"] == "unknown"

    def test_upsert_sql_has_boundary_status(self):
        from agents.endpoint_auditor import vulnerability_upsert_sql
        sql = vulnerability_upsert_sql()
        assert "boundary_status" in sql

    def test_prompt_contains_boundary_discipline(self):
        from agents.endpoint_auditor import EndpointContext, build_endpoint_prompt
        ctx = EndpointContext(method="GET", path="/coupons/{id}")
        ctx.source = EndpointSourceContext(boundary_status="unknown")
        prompt = build_endpoint_prompt(ctx, ["idor"])
        assert "跨服务边界检查" in prompt
        assert "boundary_status: unknown" in prompt
