/* Whitebox code audit SPA.
   Task creation: repo path → structured config form → scheduler pipeline.
   Chat view streams per-stage Agent activity (not legacy intent/main-control). */

const API = "/api";
const app = document.getElementById("app");
const TERMINAL_EVENTS = ["task_complete","task_error","task_cancel","task_stuck","task_stuck"];
const RUNNING_STATUSES = ["pending","preparing","recon_running","audit_running","report_running"];
const AGENT_LABELS = {
  main: "\u8c03\u5ea6\u5668", system: "\u7cfb\u7edf", scheduler: "\u8c03\u5ea6\u5668",
  recon: "\u8d44\u4ea7\u6d4b\u7ed8", asset_mapping: "\u8d44\u4ea7\u6d4b\u7ed8", arch_audit: "\u67b6\u6784\u5ba1\u8ba1",
  audit: "\u6f0f\u6d1e\u5ba1\u8ba1", endpoint_auditor: "\u63a5\u53e3\u5ba1\u8ba1",
  reflection: "\u53cd\u601d", summary: "\u603b\u7ed3", report: "\u62a5\u544a",
};
const AGENT_FILTER_ALIASES = { asset_mapping: "recon", recon: "recon", arch_audit: "arch_audit", main: "scheduler", scheduler: "scheduler" };
const PHASE_AGENT_MAP = {
  intent: "scheduler", preparing: "scheduler", gitnexus_index: "scheduler",
  recon: "recon", asset_mapping: "asset_mapping", project_overview: "scheduler",
  arch_audit: "arch_audit", reflection_auth: "reflection",
  audit: "audit", reflection_vuln: "reflection", endpoint_auditor: "endpoint_auditor",
  dispute_resolve: "audit", reproof_audit: "audit", reproof_auth: "reflection",
  summary: "summary", report: "report",
};
const PIPELINE_STEPS = [
  ["prepare", "\u51c6\u5907", ["preparing", "gitnexus_index", "intent"]],
  ["recon", "\u6d4b\u7ed8", ["asset_mapping", "recon", "project_overview"]],
  ["arch", "\u67b6\u6784", ["arch_audit", "reflection_auth"]],
  ["audit", "\u5ba1\u8ba1", ["audit", "reflection_vuln", "endpoint_auditor", "summary", "dispute_resolve", "reproof_audit", "reproof_auth"]],
  ["report", "\u62a5\u544a", ["report"]],
];
const PHASE_LABELS = {
  intent: "\u4efb\u52a1\u52a0\u8f7d", preparing: "\u4ed3\u5e93\u51c6\u5907", gitnexus_index: "GitNexus\u7d22\u5f15",
  asset_mapping: "\u8d44\u4ea7\u6d4b\u7ed8", recon: "\u8d44\u4ea7\u6d4b\u7ed8", project_overview: "\u9879\u76ee\u6982\u89c8",
  arch_audit: "\u67b6\u6784\u5ba1\u8ba1", reflection_auth: "\u9274\u6743\u53cd\u601d", reflection_vuln: "\u6f0f\u6d1e\u53cd\u601d",
  audit: "\u6f0f\u6d1e\u5ba1\u8ba1", dispute_resolve: "\u4e89\u8bae\u89e3\u51b3", reproof_audit: "\u590d\u5ba1\u6f0f\u6d1e", reproof_auth: "\u590d\u5ba1\u9274\u6743",
  summary: "\u6f0f\u6d1e\u603b\u7ed3", report: "\u62a5\u544a\u751f\u6210",
};
const LEGACY_EVENT_MESSAGES = {
  "\u610f\u56fe\u89e3\u6790\u5b8c\u6210": "\u4efb\u52a1\u914d\u7f6e\u5df2\u52a0\u8f7d",
  "\u610f\u56fe\u89e3\u6790": "\u4efb\u52a1\u914d\u7f6e\u5df2\u52a0\u8f7d",
  "intent_parsed": "\u4efb\u52a1\u914d\u7f6e\u5df2\u52a0\u8f7d",
  "repo_prepared": "\u4ed3\u5e93\u51c6\u5907\u5b8c\u6210",
  "recon_done": "\u8d44\u4ea7\u6d4b\u7ed8\u5b8c\u6210",
  "arch_audit_done": "\u67b6\u6784\u5ba1\u8ba1\u5b8c\u6210",
  "audit_done": "\u6f0f\u6d1e\u5ba1\u8ba1\u5b8c\u6210",
  "report_done": "\u62a5\u544a\u751f\u6210\u5b8c\u6210",
};
const RAW_HOOK_SKIP = new Set(["intent_parsed", "repo_prepared"]);
const STATUS_LABELS = {
  pending: "\u5f85\u6267\u884c", preparing: "\u51c6\u5907\u4e2d", recon_running: "\u6d4b\u7ed8\u4e2d",
  audit_running: "\u5ba1\u8ba1\u4e2d", report_running: "\u62a5\u544a\u4e2d", completed: "\u5df2\u5b8c\u6210",
  degraded: "\u964d\u7ea7\u5b8c\u6210",
  failed: "\u5931\u8d25", stuck: "\u5361\u4f4f", cancelled: "\u5df2\u53d6\u6d88",
  };
const VULN_STATUS_LABELS = { open: "\u5f00\u653e", confirmed: "\u5df2\u786e\u8ba4", false_positive: "\u8bef\u62a5", fixed: "\u5df2\u4fee\u590d", deferred: "\u5f85\u786e\u8ba4" };
const SEV_LABELS = { critical: "\u4e25\u91cd", high: "\u9ad8\u5371", medium: "\u4e2d\u5371", low: "\u4f4e\u5371", info: "\u4fe1\u606f" };
const SEV_FILTER_TABS = [["all", "\u5168\u90e8"], ["critical", "\u4e25\u91cd"], ["high", "\u9ad8\u5371"], ["medium", "\u4e2d\u5371"], ["low", "\u4f4e\u5371"]];
const AUTH_STATUS_LABELS = { auth: "\u9274\u6743", unauth: "\u672a\u9274\u6743" };
const AUTH_FILTER_TABS = [["all", "\u5168\u90e8"], ["auth", "\u9274\u6743"], ["unauth", "\u672a\u9274\u6743"], ["vuln", "\u6709\u6f0f\u6d1e"], ["bypass", "\u7ed5\u8fc7\u98ce\u9669"]];
const RUN_STATUS_LABELS = { running: "\u8fd0\u884c\u4e2d", completed: "\u5df2\u5b8c\u6210", failed: "\u5931\u8d25", success: "\u6210\u529f", pending: "\u7b49\u5f85\u4e2d", cancelled: "\u5df2\u53d6\u6d88", stuck: "\u5361\u4f4f" };
const HEALTH_LABELS = { ok: "\u6b63\u5e38", degraded: "\u964d\u7ea7", error: "\u5f02\u5e38" };
const DISPUTE_STATUS_LABELS = { open: "\u5f85\u5904\u7406", resolving: "\u5904\u7406\u4e2d", resolved: "\u5df2\u89e3\u51b3", manual_review: "\u4eba\u5de5\u590d\u6838" };
const VERDICT_LABELS = { agree: "\u540c\u610f", dispute: "\u4e89\u8bae", reject: "\u9a73\u56de", accept: "\u63a5\u53d7", confirmed: "\u5df2\u786e\u8ba4", false_positive: "\u8bef\u62a5" };
const TARGET_TYPE_LABELS = { endpoint: "\u63a5\u53e3", finding: "\u6f0f\u6d1e", vulnerability: "\u6f0f\u6d1e", auth: "\u9274\u6743", filter: "\u8fc7\u6ee4\u5668", security_profile: "\u5b89\u5168\u753b\u50cf" };
const BLACKBOARD_KIND_LABELS = { auth: "\u9274\u6743", filter: "\u8fc7\u6ee4", vuln: "\u6f0f\u6d1e", arch: "\u67b6\u6784", asset: "\u8d44\u4ea7", general: "\u901a\u7528" };
const EVIDENCE_GRADE_LABELS = { strong: "\u5f3a", moderate: "\u4e2d", weak: "\u5f31", expert: "\u4e13\u5bb6", reference: "\u53c2\u8003", A: "A\u7ea7", B: "B\u7ea7", C: "C\u7ea7" };
const CIRCUIT_LABELS = { open: "\u5df2\u6253\u5f00", closed: "\u5df2\u5173\u95ed", half_open: "\u534a\u5f00" };
const REFLECTION_STATUS_LABELS = { confirmed: "\u5df2\u786e\u8ba4", disputed: "\u6709\u4e89\u8bae", rejected: "\u5df2\u9a73\u56de", pending: "\u5f85\u590d\u6838", passed: "\u901a\u8fc7", failed: "\u672a\u901a\u8fc7" };
const REPO_TYPE_LABELS = { local: "\u672c\u5730", git: "Git \u4ed3\u5e93" };
const AUDIT_MODE_LABELS = { full: "全量审计", full_project: "整项目", interface: "指定接口", incremental: "增量审计" };
const PROJECT_TYPE_LABELS = { toc: "ToC", tob: "ToB", web: "Web 应用", api: "API 服务", mobile: "移动端", microservice: "微服务" };
const ENDPOINT_TASK_STATUS = { success: "\u6210\u529f", failed: "\u5931\u8d25", pending: "\u7b49\u5f85", running: "\u8fd0\u884c\u4e2d" };
const BUSINESS_RISK_LABELS = { critical: "\u4e25\u91cd", high: "\u9ad8", medium: "\u4e2d", low: "\u4f4e" };
const REPAIR_PRIORITY_LABELS = { p0: "P0 \u7d27\u6025", p1: "P1 \u9ad8", p2: "P2 \u4e2d", p3: "P3 \u4f4e" };
const EVENT_TYPE_LABELS = {
  llm_request: "LLM \u8f93\u5165", llm_response: "LLM \u8f93\u51fa", tool_call: "\u5de5\u5177\u8c03\u7528", tool_result: "\u5de5\u5177\u7ed3\u679c", tool_error: "\u5de5\u5177\u9519\u8bef",
  phase_start: "\u9636\u6bb5\u5f00\u59cb", phase_complete: "\u9636\u6bb5\u5b8c\u6210", task_start: "\u4efb\u52a1\u5f00\u59cb", task_complete: "\u4efb\u52a1\u5b8c\u6210",
  task_error: "\u4efb\u52a1\u9519\u8bef", thinking_start: "\u601d\u8003\u5f00\u59cb", thinking_end: "\u601d\u8003\u7ed3\u675f", finding_new: "\u65b0\u589e\u6f0f\u6d1e",
  finding_update: "\u6f0f\u6d1e\u66f4\u65b0", progress: "\u8fdb\u5ea6", error: "\u9519\u8bef", warning: "\u8b66\u544a", info: "\u4fe1\u606f",
};

function enumLabel(dict, key, fallback) {
  if (key == null || key === "") return fallback != null ? fallback : "-";
  const k = String(key).toLowerCase();
  return dict[key] || dict[k] || fallback || key;
}
function sevText(s) { return enumLabel(SEV_LABELS, (s || "info").toLowerCase(), s); }
function normAuthStatus(s) { return String(s || "").toLowerCase() === "auth" ? "auth" : "unauth"; }
function authLabel(s) { return enumLabel(AUTH_STATUS_LABELS, normAuthStatus(s), "\u672a\u9274\u6743"); }
function authBadge(s) { const k = normAuthStatus(s); return '<span class="badge ' + esc(k) + '">' + esc(authLabel(k)) + "</span>"; }
function runStatusBadge(s) { const k = s || "pending"; return '<span class="badge ' + esc(k) + '">' + esc(enumLabel(RUN_STATUS_LABELS, k, enumLabel(STATUS_LABELS, k, k))) + "</span>"; }
function phaseLabel(p) { return enumLabel(PHASE_LABELS, p, p); }
function humanizeEventMessage(evt) {
  const etype = (evt && (evt.type || evt.event_type)) || "";
  const msg = (evt && evt.message) || "";
  const stage = evt ? eventStage(evt) : "";
  const m = (evt && evt.metadata) || {};
  if (LEGACY_EVENT_MESSAGES[msg]) return LEGACY_EVENT_MESSAGES[msg];
  if (LEGACY_EVENT_MESSAGES[etype]) return LEGACY_EVENT_MESSAGES[etype];
  if (stage === "intent") return msg || "\u4efb\u52a1\u914d\u7f6e\u5df2\u52a0\u8f7d";
  if (etype === "task_start" && (!msg || msg === "task_start")) return "\u4efb\u52a1\u5df2\u542f\u52a8";
  if (etype === "recon_done" || msg === "recon_done") {
    const n = m.endpoint_count != null ? m.endpoint_count : m.endpoints;
    return "\u8d44\u4ea7\u6d4b\u7ed8\u5b8c\u6210" + (n != null ? " \u00b7 " + n + " \u4e2a\u63a5\u53e3" : "");
  }
  if (!msg && EVENT_TYPE_LABELS[etype]) return EVENT_TYPE_LABELS[etype];
  if (msg === etype && EVENT_TYPE_LABELS[etype]) return EVENT_TYPE_LABELS[etype];
  return msg;
}
function shouldSkipEvent(evt) {
  const etype = evt.type || evt.event_type || "";
  const msg = evt.message || "";
  if (RAW_HOOK_SKIP.has(etype) || RAW_HOOK_SKIP.has(msg)) return true;
  return false;
}
function trackStageFromEvent(evt) {
  const etype = evt.type || evt.event_type || "";
  const st = eventStage(evt);
  if (st) { state.latestStage = st; return; }
  const fallback = {
    recon_done: "asset_mapping", arch_audit_done: "arch_audit", audit_done: "audit",
    report_done: "report", reflection_auth_done: "reflection_auth", reflection_vuln_done: "reflection_vuln",
  };
  if (fallback[etype]) state.latestStage = fallback[etype];
}
function resetChatStreamState() {
  state.toolBuckets = {};
  state.latestStage = "";
  state.seenPhaseMarkers = new Set();
  state.seenLlmKeys = new Set();
  state.thinkingEl = null;
  state.toolEl = null;
}
function isSchedulerEvent(evt) {
  const agent = evt.agent_name || evt.agent || "";
  const stage = eventStage(evt);
  return agent === "main" || agent === "system" || agent === "scheduler" ||
    stage === "intent" || stage === "preparing" || stage === "gitnexus_index";
}
function endpointLabel(ep, id) {
  if (ep) return (ep.http_method || "GET").toUpperCase() + " " + (ep.path || "");
  return id ? "\u63a5\u53e3 #" + id : "-";
}

// 精简模式隐藏 token 流与思考过程;工具调用聚合为次数摘要
const COMPACT_HIDDEN = ["thinking_start", "thinking_token", "thinking_end"];

function statusBadge(status) {
  const running = RUNNING_STATUSES.includes(status);
  const label = STATUS_LABELS[status] || status;
  return '<span class="badge ' + status + (running ? " running" : "") + '">' + esc(label) + "</span>";
}
function fmtJson(v) {
  if (v == null || v === "") return "";
  if (typeof v === "string") { try { return JSON.stringify(JSON.parse(v), null, 2); } catch { return v; } }
  return JSON.stringify(v, null, 2);
}
function fmtSec(s) { if (!s) return "-"; if (s < 60) return s + "s"; if (s < 3600) return Math.floor(s/60)+"m"; return Math.floor(s/3600)+"h"+Math.floor((s%3600)/60)+"m"; }
function fmtCents(c) { return c == null ? "-" : (c / 100).toFixed(2) + " \u5143"; }
function parseInterfaces(v) {
  if (!v) return [];
  if (Array.isArray(v)) return v;
  try { const p = JSON.parse(v); return Array.isArray(p) ? p : []; } catch { return []; }
}
function compactText(v) {
  return String(v == null ? "" : v).replace(/\s+/g, " ").trim();
}
function parseAuthMethodItems(value) {
  if (!value) return [];
  let parsed = value;
  if (typeof value === "string") {
    try { parsed = JSON.parse(value); } catch { return [value]; }
  }
  if (Array.isArray(parsed)) return parsed;
  if (parsed && typeof parsed === "object") {
    if (Array.isArray(parsed.auth_methods_found)) return parsed.auth_methods_found;
    return Object.entries(parsed).map(([k, v]) => v === true ? k : (typeof v === "string" ? k + ":" + v : v));
  }
  return [parsed];
}
function authMethodTypeLabel(value) {
  const raw = compactText(value);
  const key = raw.toLowerCase().replace(/_/g, "-");
  const map = {
    filter: "过滤器",
    "servlet-filter": "过滤器",
    interceptor: "拦截器",
    annotation: "注解",
    annotations: "注解",
    aop: "AOP切面",
    aspect: "AOP切面",
    gateway: "网关",
    "endpoint-internal": "接口内校验",
    internal: "接口内校验",
    "源码调用鉴权": "源码调用鉴权",
    "method-security": "方法级注解",
    jwt: "JWT",
    session: "Session",
    cookie: "Cookie",
    header: "Header",
    shiro: "Shiro",
    "spring-security": "Spring Security",
    "url规则": "全局鉴权规则",
    "注解": "权限注解校验",
    "无": "无",
  };
  return map[key] || raw;
}
function formatAuthMethodItem(item, verbose) {
  if (item == null || item === "") return "";
  if (typeof item === "string") return authMethodTypeLabel(item);
  if (typeof item !== "object") return authMethodTypeLabel(item);
  // 源码调用鉴权(S3):渲染为 "源码调用 @ 文件:行号"
  if (item.type === "source_call" || item.type === "source_call_indirect") {
    const base = item.type === "source_call" ? "源码调用" : "源码调用(间接)";
    return item.location ? base + " @ " + item.location : base;
  }
  const parts = [];
  if (item.type) parts.push(authMethodTypeLabel(item.type));
  else if (item.mechanism) parts.push(authMethodTypeLabel(item.mechanism));
  else if (item.name) parts.push(authMethodTypeLabel(item.name));
  if (verbose && item.rule) parts.push(item.rule);
  if (verbose && Array.isArray(item.annotation_names) && item.annotation_names.length) parts.push(item.annotation_names.join("/"));
  if (verbose && item.annotation) parts.push(item.annotation);
  if (verbose && item.location) parts.push("@" + item.location);
  if (parts.length) return compactText(parts.join(" "));
  return verbose ? compactText(fmtJson(item)) : "";
}
function formatAuthMethods(value) {
  const items = parseAuthMethodItems(value);
  const labels = [];
  for (const item of items) {
    const label = formatAuthMethodItem(item, false);
    if (label && !labels.includes(label)) labels.push(label);
  }
  if (!labels.length) return "";
  const shown = labels.slice(0, 3).join("、") + (labels.length > 3 ? "等" : "");
  return shown + (items.length > 1 ? "（" + items.length + "处）" : "");
}
function authMethodCount(value) {
  return parseAuthMethodItems(value).length;
}
function formatAuthMethodEvidence(value) {
  return parseAuthMethodItems(value).map(item => formatAuthMethodItem(item, true)).filter(Boolean).join("\n");
}
function endpointAuthDescription(ep) {
  const ev = ep && ep.auth_evidence && typeof ep.auth_evidence === "object" ? ep.auth_evidence : {};
  const base = compactText((ep && ep.auth_description) || ev.auth_description || ev.description || ev.matched_by || ev.summary);
  // 仲裁修正标注(P7)
  if (ev.decision_source === "arbitration") {
    return "[经复审修正]" + (base ? " " + base : "");
  }
  return base;
}
function endpointAuthMethodText(ep) {
  const aiText = endpointAuthDescription(ep);
  if (aiText) return aiText;
  if (normAuthStatus(ep && ep.auth_status) === "unauth") return "未发现有效鉴权";
  const count = authMethodCount(ep && ep.auth_methods);
  const typeText = authMethodTypeLabel(ep && ep.auth_type);
  const methodsText = formatAuthMethods(ep && ep.auth_methods);
  if (typeText === "全局鉴权规则") return "全局鉴权规则" + (count > 1 ? "（" + count + "处）" : "");
  if (typeText && typeText !== "\u65e0") return typeText + (count > 1 ? "（" + count + "处）" : "");
  if (methodsText) {
    if (methodsText.includes("过滤器") || methodsText.includes("拦截器")) return "全局鉴权规则" + (count > 1 ? "（" + count + "处）" : "");
    return methodsText;
  }
  return "";
}
function endpointAuthEvidenceText(ep) {
  return formatAuthMethodEvidence(ep && ep.auth_methods);
}
function endpointBusinessText(ep, findings) {
  const fromEndpoint = compactText(ep && ep.business_description);
  if (fromEndpoint) return fromEndpoint;
  const candidates = (findings || []).map(f => compactText(f.business_description)).filter(Boolean);
  candidates.sort((a, b) => b.length - a.length);
  return candidates[0] || "";
}

const state = {
  view: "welcome", currentTaskId: null, tasks: [], task: null,
  findings: [], endpoints: [], report: null, metrics: null,
  eventSource: null, lastSeq: 0, heartbeatTimer: null, reconnectAttempts: 0, _sseClosing: false,
  includeThinking: true, includeToolCalls: true, compactMode: true,
  configTab: "system", taskTab: "chat", panelOpen: false, panelType: null, _statsLoaded: false,
  thinkingEl: null, toolEl: null, eventCount: 0, findingCount: 0, endpointCount: 0,
  latestStage: "", toolBuckets: {}, seenPhaseMarkers: new Set(), seenLlmKeys: new Set(),
};

function api(path, opts) {
  const r = fetch(API + path, opts);
  return r.then(res => {
    if (!res.ok) return res.text().then(t => { throw new Error(res.status + " " + t); });
    const ct = res.headers.get("content-type") || "";
    return ct.includes("json") ? res.json() : res.text();
  });
}
function el(tag, cls, html) { const e = document.createElement(tag); if (cls) e.className = cls; if (html !== undefined) e.innerHTML = html; return e; }
function esc(s) { if (s == null) return ""; return String(s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }

// === Skeleton screen helpers ===
function skeletonLines(count, widths) {
  const w = widths || ["w80","w60","w40"];
  let h = "";
  for (let i = 0; i < count; i++) h += '<div class="skeleton skeleton-line ' + w[i % w.length] + '"></div>';
  return h;
}
function skeletonCards(count) {
  let h = '<div class="skeleton-grid">';
  for (let i = 0; i < count; i++) h += '<div class="skeleton-stat"><div class="skeleton skeleton-line"></div><div class="skeleton skeleton-line"></div></div>';
  return h + '</div>';
}
function skeletonList(count) {
  let h = "";
  for (let i = 0; i < count; i++) h += '<div class="skeleton-card">' + skeletonLines(2) + '</div>';
  return h;
}

// === Error box with retry ===
function errorBoxHtml(msg, retryFn) {
  const id = 'err-' + Math.random().toString(36).slice(2, 8);
  setTimeout(() => {
    const btn = document.getElementById(id);
    if (btn && retryFn) btn.onclick = retryFn;
  }, 0);
  return '<div class="error-box"><span>\u26a0 ' + esc(msg) + '</span><button class="retry-btn" id="' + id + '">\u91cd\u8bd5</button></div>';
}

// === Empty state with SVG icon + guidance text ===
const EMPTY_ICONS = {
  box: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 8l-9-5-9 5v8l9 5 9-5V8z"/><path d="M3 8l9 5 9-5"/><path d="M12 13v8"/></svg>',
  check: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><path d="M8 12l3 3 5-6"/></svg>',
  list: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/></svg>',
  doc: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><path d="M14 2v6h6"/><path d="M9 13h6M9 17h6"/></svg>',
  search: '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>',
};
function emptyStateHtml(icon, title, desc) {
  return '<div class="empty-state"><div class="icon">' + (EMPTY_ICONS[icon] || EMPTY_ICONS.box) + '</div><div class="empty-title">' + esc(title) + '</div>' + (desc ? '<div class="empty-desc">' + esc(desc) + '</div>' : '') + '</div>';
}

// === Count-up animation ===
function animateCountUp(el, target, duration) {
  duration = duration || 600;
  const start = 0;
  const startTime = performance.now();
  function step(now) {
    const progress = Math.min((now - startTime) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + (target - start) * eased);
    if (progress < 1) requestAnimationFrame(step);
    else { el.textContent = target; el.classList.add("animating"); setTimeout(() => el.classList.remove("animating"), 400); }
  }
  requestAnimationFrame(step);
}
function confidenceBadges(f) {
  const tp = Number(f && f.tp_confidence);
  const fp = Number(f && f.fp_confidence);
  let html = "";
  if (Number.isFinite(tp) && tp > 0) html += '<span class="conf-chip tp" title="True positive confidence">TP ' + esc(tp) + '</span>';
  if (Number.isFinite(fp) && fp > 0) html += '<span class="conf-chip fp" title="False positive confidence">FP ' + esc(fp) + '</span>';
  return html;
}
function repoLabel(p) { if (!p) return ""; const parts = p.replace(/\\\\/g, "/").replace(/\.git$/, "").split("/"); return parts[parts.length-1] || p; }
function timeShort(s) { if (!s) return ""; const d = new Date(s); if (isNaN(d)) return s; return d.toLocaleString("zh-CN",{month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"}); }
function durationShort(start, end) { if (!start) return ""; const e = end ? new Date(end) : new Date(); const s = new Date(start); const sec = Math.floor((e - s) / 1000); if (sec < 60) return sec + "s"; if (sec < 3600) return Math.floor(sec/60) + "m" + (sec%60) + "s"; return Math.floor(sec/3600) + "h" + Math.floor((sec%3600)/60) + "m"; }
function sevLabel(s) { const k = (s || "info").toLowerCase(); return '<span class="sev ' + k + '">' + esc(sevText(k)) + "</span>"; }

/** 展示用等级：优先终审 final_severity，否则审计 severity（与后端 display_severity 一致） */
function displaySeverity(f) {
  if (!f) return "info";
  const finalSev = String(f.final_severity || "").trim().toLowerCase();
  if (finalSev) return finalSev;
  return String(f.severity || "info").trim().toLowerCase() || "info";
}
function agentLabel(name) { return AGENT_LABELS[name] || name || ""; }
function eventStage(evt) {
  const m = evt.metadata || {};
  return m.stage || evt.phase || m.phase || "";
}
function resolveEventAgent(evt, fallback) {
  const stage = eventStage(evt);
  if (stage && PHASE_AGENT_MAP[stage]) return PHASE_AGENT_MAP[stage];
  const raw = evt.agent_name || evt.agent || fallback || "system";
  if (raw === "main" || raw === "scheduler") {
    if (state.latestStage && PHASE_AGENT_MAP[state.latestStage]) return PHASE_AGENT_MAP[state.latestStage];
    const tp = state.task && state.task.current_phase;
    if (tp && PHASE_AGENT_MAP[tp]) return PHASE_AGENT_MAP[tp];
    return "scheduler";
  }
  if (AGENT_LABELS[raw]) return raw;
  return raw;
}
function eventStageLabel(evt) {
  const st = eventStage(evt);
  return st ? phaseLabel(st) : "";
}
function normalizeAgentTag(agent) {
  if (!agent) return "system";
  if (agent === "main") return "scheduler";
  return AGENT_FILTER_ALIASES[agent] || agent;
}
function agentMatchesFilter(agentTag, filter) {
  if (!filter || filter === "all") return true;
  if (agentTag === "system" || agentTag === "user") return true;
  const tag = normalizeAgentTag(agentTag);
  const f = normalizeAgentTag(filter);
  return tag === f || tag === filter || agentTag === filter;
}
function summarizeText(v, max) {
  max = max || 140;
  if (v == null || v === "") return "";
  const s = typeof v === "string" ? v : JSON.stringify(v);
  return s.length > max ? s.slice(0, max) + "\u2026" : s;
}
function fmtMetaBrief(m) {
  if (!m || typeof m !== "object") return "";
  const parts = [];
  if (m.endpoint_count != null) parts.push(m.endpoint_count + " \u4e2a\u63a5\u53e3");
  if (m.endpoints != null) parts.push(m.endpoints + " \u4e2a\u63a5\u53e3");
  if (m.findings != null) parts.push(m.findings + " \u4e2a\u6f0f\u6d1e");
  if (m.count != null) parts.push(m.count + " \u9879");
  if (m.extracted != null) parts.push("\u63d0\u53d6 " + m.extracted);
  if (m.route_count != null) parts.push(m.route_count + " \u6761\u8def\u7531");
  return parts.join(" \u00b7 ");
}
function sevLegendHtml(counts) {
  let html = "";
  for (const [k, color] of [["critical", "var(--red)"], ["high", "#ff7b72"], ["medium", "var(--amber)"], ["low", "var(--accent)"], ["info", "var(--text-mute)"]]) {
    const v = counts[k] || 0;
    html += '<span class="sev-leg-item"><span class="sl-dot" style="background:' + color + '"></span>' + esc(sevText(k)) + ' <span class="sl-n">' + v + "</span></span>";
  }
  return html;
}
function sevBarHtml(counts) {
  let html = "";
  for (const [k] of [["critical"], ["high"], ["medium"], ["low"], ["info"]]) {
    const v = counts[k] || 0;
    if (v) html += '<div class="sb-' + k + '" style="flex:' + v + '"></div>';
  }
  return html;
}

// === Router ===
window.addEventListener("hashchange", route);
function route() {
  const hash = location.hash.slice(1);
  closeSSE();
  state.panelOpen = false; state._statsLoaded = false; state.findings = []; state.endpoints = []; state.metrics = null; state.taskTab = "chat";
  if (!hash || hash === "/") { state.view = "welcome"; state.currentTaskId = null; renderApp(); }
  else if (hash === "/dashboard") { state.view = "dashboard"; renderApp(); }
  else if (hash === "/config") { state.view = "config"; renderApp(); }
  else if (hash.startsWith("/task/")) {
    const parts = hash.split("/");
    state.currentTaskId = parts[2]; state.view = "task"; renderApp();
  } else { state.view = "welcome"; state.currentTaskId = null; renderApp(); }
}

// === App shell ===
function renderApp() {
  app.innerHTML = "";
  const shell = el("div", "shell");
  shell.appendChild(renderSidebar());
  const main = el("div", "main");
  if (state.view === "dashboard" || state.view === "config") main.classList.add("main-page");
  if (state.view === "welcome") renderChat(main);
  else if (state.view === "dashboard") renderDashboard(main);
  else if (state.view === "task") renderTaskView(main);
  else if (state.view === "config") renderConfig(main);
  shell.appendChild(main);
  app.appendChild(shell);
  if (state.panelOpen) renderSidePanel(app.querySelector(".main"));
  // Mobile bottom navigation
  renderMobileNav();
}

function renderMobileNav() {
  const existing = document.querySelector(".mobile-nav");
  if (existing) existing.remove();
  const nav = el("div", "mobile-nav");
  const items = [
    { hash: "/", icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/></svg>', label: "\u9996\u9875", view: "welcome" },
    { hash: "/dashboard", icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>', label: "\u4eea\u8868\u76d8", view: "dashboard" },
    { hash: "/config", icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>', label: "\u914d\u7f6e", view: "config" },
  ];
  for (const item of items) {
    const btn = el("button", state.view === item.view ? "active" : "");
    btn.innerHTML = item.icon + '<span>' + item.label + '</span>';
    btn.onclick = () => location.hash = item.hash;
    nav.appendChild(btn);
  }
  document.body.appendChild(nav);
}
function renderSidebar() {
  const sb = el("div", "sidebar");
  sb.innerHTML =
    '<div class="sidebar-brand">' +
    '<div class="logo"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>' +
    '<div><div class="name">\u767d\u76d2\u5ba1\u8ba1</div><div class="sub">\u5b89\u5168\u5ba1\u8ba1\u7cfb\u7edf</div></div></div>' +
    '<button class="sidebar-collapse-btn" id="sb-collapse" title="\u6298\u53e0/\u5c55\u5f00"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 17l-5-5 5-5M18 17l-5-5 5-5"/></svg></button>' +
    '<div class="sidebar-new"><button id="sb-new"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 5v14M5 12h14"/></svg>\u65b0\u5efa\u5ba1\u8ba1</button></div>' +
    '<div class="sidebar-label">\u5ba1\u8ba1\u4efb\u52a1</div>' +
    '<div class="sidebar-tasks" id="sb-tasks"><div class="loading" style="padding:20px">\u52a0\u8f7d\u4e2d...</div></div>' +
    '<div class="sidebar-footer">' +
    '<button id="sb-dashboard"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>\u4eea\u8868\u76d8</button>' +
    '<button id="sb-config"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>\u7cfb\u7edf\u914d\u7f6e</button>' +
    '</div>';
  sb.querySelector("#sb-new").onclick = () => location.hash = "/";
  sb.querySelector("#sb-config").onclick = () => location.hash = "/config";
  sb.querySelector("#sb-dashboard").onclick = () => location.hash = "/dashboard";
  sb.querySelector("#sb-collapse").onclick = () => { sb.classList.toggle("collapsed"); };
    if (state.view === "dashboard") sb.querySelector("#sb-dashboard").classList.add("active");
    if (state.view === "config") sb.querySelector("#sb-config").classList.add("active");
  loadSidebarTasks(sb);
  return sb;
}
async function loadSidebarTasks(sb) {
  try {
    state.tasks = await api("/tasks?limit=100");
    const list = sb.querySelector("#sb-tasks"); if (!list) return; list.innerHTML = "";
    if (!state.tasks.length) { list.appendChild(el("div","empty-sm","\u6682\u65e0\u4efb\u52a1")); return; }
    state.tasks.sort((a, b) => {
      const ar = RUNNING_STATUSES.includes(a.status) ? 0 : 1;
      const br = RUNNING_STATUSES.includes(b.status) ? 0 : 1;
      if (ar !== br) return ar - br;
      return (b.created_at || "").localeCompare(a.created_at || "");
    });
    for (const t of state.tasks) {
      const running = RUNNING_STATUSES.includes(t.status);
      const item = el("div", "task-item");
      if (t.id === state.currentTaskId) item.classList.add("active");
      // Status indicator class
      if (running) item.classList.add("ti-running");
      else if (t.status === "completed") item.classList.add("ti-completed");
      else if (t.status === "failed" || t.status === "stuck") item.classList.add("ti-failed");
      else if (t.status === "degraded") item.classList.add("ti-degraded");
      else if (t.status === "cancelled") item.classList.add("ti-cancelled");
      const del = running ? "" : '<button class="ti-del" data-del="' + esc(t.id) + '" title="\u5220\u9664">\u00d7</button>';
      // Truncate task ID: show first 8 chars for UUIDs
      const displayId = t.id.length > 12 ? t.id.slice(0, 8) + "\u2026" : t.id;
      item.innerHTML = '<div class="ti-id">' + esc(displayId) + "</div>" +
        '<div class="ti-meta">' + statusBadge(t.status) + '<span class="ti-repo">' + esc(repoLabel(t.repo_path)) + "</span>" + del + "</div>";
      item.onclick = (e) => { if (e.target.classList.contains("ti-del")) return; location.hash = "/task/" + t.id; };
      list.appendChild(item);
    }
    list.querySelectorAll("[data-del]").forEach(btn => {
      btn.onclick = async (e) => { e.stopPropagation(); if (!confirm("\u5220\u9664\u4efb\u52a1 " + btn.dataset.del + "?")) return; try { await api("/tasks/" + encodeURIComponent(btn.dataset.del), { method: "DELETE" }); loadSidebarTasks(sb); if (state.currentTaskId === btn.dataset.del) location.hash = "/"; } catch (err) { alert("\u5220\u9664\u5931\u8d25: " + err.message); } };
    });
  } catch (e) { const lst = sb.querySelector("#sb-tasks"); if (lst) lst.innerHTML = '<div class="error-box">\u52a0\u8f7d\u5931\u8d25</div>'; }
}

// === Welcome (chat view with no task) ===
// === Dashboard ===
async function renderDashboard(main) {
  const topbar = el("div", "topbar");
  topbar.innerHTML = '<div class="tb-title">\u4eea\u8868\u76d8</div>';
  main.appendChild(topbar);
  const body = el("div", "config-body");
  // Skeleton loading state
  body.innerHTML = skeletonCards(8) + '<div class="skeleton-card">' + skeletonLines(3) + '</div>';
  main.appendChild(body);
  try {
    const d = await api("/dashboard");
    const tc = d.tasks.by_status || {};
    const sc = d.findings.by_severity || {};
    const totalRunning = (tc.recon_running||0)+(tc.audit_running||0)+(tc.report_running||0)+(tc.preparing||0)+(tc.pending||0);
    const totalDone = tc.completed||0;
    const totalDegraded = tc.degraded||0;
    const totalFailed = (tc.failed||0)+(tc.stuck||0);
    body.innerHTML = "";
    const grid = el("div", "mon-grid");
    const stats = [
      [d.tasks.total, "\u603b\u4efb\u52a1", "var(--accent)"],
      [totalRunning, "\u8fd0\u884c\u4e2d", "var(--accent)"],
      [totalDone, "\u5df2\u5b8c\u6210", "var(--green)"],
      [totalDegraded, "\u964d\u7ea7\u5b8c\u6210", "var(--amber)"],
      [totalFailed, "\u5931\u8d25/\u5361\u4f4f", "var(--red)"],
      [d.findings.total, "\u603b\u6f0f\u6d1e", "var(--red)"],
      [d.endpoints, "\u603b\u63a5\u53e3", "var(--accent)"],
      [sc.critical||0, "\u4e25\u91cd", "var(--red)"],
      [sc.high||0, "\u9ad8\u5371", "#ff7b72"],
      [sc.medium||0, "\u4e2d\u5371", "var(--amber)"],
      [sc.low||0, "\u4f4e\u5371", "var(--accent)"],
    ];
    for (const [val, lbl, color] of stats) {
      const card = el("div", "mon-card", '<div class="val count-up" style="color:'+color+'" data-target="'+val+'">0</div><div class="lbl">'+lbl+'</div>');
      grid.appendChild(card);
    }
    body.appendChild(grid);
    // Animate count-up after render
    requestAnimationFrame(() => {
      grid.querySelectorAll(".count-up").forEach(el => {
        animateCountUp(el, parseInt(el.dataset.target) || 0);
      });
    });

    // Severity bar
    if (d.findings.total > 0) {
      const sevCard = el("div", "cfg-card");
      let barHtml = '<h2>\u6f0f\u6d1e\u4e25\u91cd\u5ea6\u5206\u5e03</h2><div class="sev-bar" style="max-width:600px">';
      const sevs = [["critical",sc.critical||0,"var(--red)"],["high",sc.high||0,"#ff7b72"],["medium",sc.medium||0,"var(--amber)"],["low",sc.low||0,"var(--accent)"],["info",sc.info||0,"var(--text-mute)"]];
      for (const [k,v,color] of sevs) { if (v) barHtml += '<div class="sb-'+k+'" style="flex:'+v+'" data-tooltip="'+esc(sevText(k))+' '+v+'"></div>'; }
      barHtml += '</div><div class="sev-legend" style="margin-top:8px">';
      for (const [k,v,color] of sevs) { barHtml += '<span class="sev-leg-item"><span class="sl-dot" style="background:'+color+'"></span>'+esc(sevText(k))+' <span class="sl-n">'+v+'</span></span>'; }
      barHtml += '</div>';
      sevCard.innerHTML = barHtml;
      body.appendChild(sevCard);
    }

    // Task status breakdown
    if (Object.keys(tc).length) {
      const tsCard = el("div", "cfg-card");
      tsCard.innerHTML = '<h2>\u4efb\u52a1\u72b6\u6001\u5206\u5e03</h2><div class="sev-legend">';
      for (const [k, v] of Object.entries(tc)) {
        if (v) tsCard.innerHTML += '<span class="sev-leg-item"><span class="sl-n">' + v + '</span> ' + esc(enumLabel(STATUS_LABELS, k, k)) + '</span>';
      }
      tsCard.innerHTML += '</div>';
      body.appendChild(tsCard);
    }

    // Finding status breakdown
    const fst = d.findings.by_status || {};
    if (d.findings.total > 0) {
      const fsCard = el("div", "cfg-card");
      fsCard.innerHTML = '<h2>\u6f0f\u6d1e\u5904\u7406\u72b6\u6001</h2><div class="sev-legend">';
      for (const [k, v] of Object.entries(fst)) {
        if (v) fsCard.innerHTML += '<span class="sev-leg-item"><span class="sl-n">' + v + '</span> ' + esc(VULN_STATUS_LABELS[k] || k) + '</span>';
      }
      fsCard.innerHTML += '</div>';
      body.appendChild(fsCard);
    }

    // System runtime snapshot
    try {
      const metrics = await api("/metrics");
      const mCard = el("div", "cfg-card");
      const icoClock = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/></svg>';
      const icoZap = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/></svg>';
      const icoCpu = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>';
      let mHtml = '<h2><span style="display:inline-flex;vertical-align:-2px;margin-right:6px;opacity:.7">' + icoCpu + '</span>\u7cfb\u7edf\u8fd0\u884c\u72b6\u6001</h2><div class="stat-grid">';
      mHtml += '<div class="stat-card"><div class="val">' + fmtSec(metrics.process && metrics.process.uptime_seconds) + '</div><div class="lbl"><span style="display:inline-flex;vertical-align:-2px;margin-right:4px;opacity:.6">' + icoClock + '</span>\u8fd0\u884c\u65f6\u957f</div></div>';
      if (metrics.llm && !metrics.llm.error) {
        mHtml += '<div class="stat-card"><div class="val">' + (metrics.llm.calls||0) + '</div><div class="lbl"><span style="display:inline-flex;vertical-align:-2px;margin-right:4px;opacity:.6">' + icoZap + '</span>LLM\u8c03\u7528</div></div>';
        mHtml += '<div class="stat-card"><div class="val">' + ((metrics.llm.input_tokens||0)+(metrics.llm.output_tokens||0)).toLocaleString() + '</div><div class="lbl">\u4ee4\u724c\u6570</div></div>';
      }
      if (metrics.tasks && !metrics.tasks.error) {
        mHtml += '<div class="stat-card"><div class="val" style="color:var(--amber)">' + (metrics.tasks.running||0) + '</div><div class="lbl">\u8fd0\u884c\u4e2d</div></div>';
        mHtml += '<div class="stat-card"><div class="val" style="color:var(--red)">' + (metrics.tasks.stuck||0) + '</div><div class="lbl">\u5361\u4f4f</div></div>';
        if (metrics.tasks.retry_backlog) mHtml += '<div class="stat-card"><div class="val">' + metrics.tasks.retry_backlog + '</div><div class="lbl">\u91cd\u8bd5\u961f\u5217</div></div>';
      }
      mHtml += '</div>';
      if (metrics.circuit_open_count > 0) mHtml += '<div class="error-box" style="margin-top:10px">\u7194\u65ad\u5668\u6253\u5f00: ' + metrics.circuit_open_count + ' \u4e2a</div>';
      mHtml += '<div style="margin-top:10px"><button class="btn ghost sm" id="dash-metrics">\u67e5\u770b\u5b8c\u6574\u6307\u6807</button></div>';
      mCard.innerHTML = mHtml;
      body.appendChild(mCard);
      mCard.querySelector("#dash-metrics").onclick = () => { state.configTab = "runtime"; location.hash = "/config"; };
    } catch {}

    // Recent tasks
    const rtCard = el("div", "cfg-card");
    if (!d.recent_tasks || !d.recent_tasks.length) {
      rtCard.innerHTML = '<h2>\u6700\u8fd1\u4efb\u52a1</h2>' + emptyStateHtml("box", "\u6682\u65e0\u4efb\u52a1", "\u521b\u5efa\u7b2c\u4e00\u4e2a\u5ba1\u8ba1\u4efb\u52a1\u540e\u5c06\u5728\u8fd9\u91cc\u663e\u793a");
      body.appendChild(rtCard);
    } else {
    rtCard.innerHTML = '<h2>\u6700\u8fd1\u4efb\u52a1</h2><table class="data-table"><thead><tr><th>\u4efb\u52a1 ID</th><th>\u72b6\u6001</th><th>\u4ed3\u5e93</th><th>\u6f0f\u6d1e</th><th>\u521b\u5efa\u65f6\u95f4</th></tr></thead><tbody id="dash-recent-tb"></tbody></table>';
    body.appendChild(rtCard);
    const tb = rtCard.querySelector("#dash-recent-tb");
    for (const t of d.recent_tasks) {
      const tr = el("tr");
      tr.style.cursor = "pointer";
      tr.innerHTML = '<td class="id-cell" data-label="\u4efb\u52a1 ID">' + esc(t.id) + '</td><td data-label="\u72b6\u6001">' + statusBadge(t.status) + '</td><td data-label="\u4ed3\u5e93">' + esc(repoLabel(t.repo_path)) + '</td><td data-label="\u6f0f\u6d1e">' + (t.finding_count ? '<span class="badge failed">' + t.finding_count + '</span>' : '-') + '</td><td data-label="\u521b\u5efa\u65f6\u95f4">' + esc(timeShort(t.created_at)) + '</td>';
      tr.onclick = () => location.hash = "/task/" + t.id;
      tb.appendChild(tr);
    }
    }
  } catch (e) { body.innerHTML = errorBoxHtml(e.message, () => renderDashboard(main)); }
}

function renderChat(main) {
  const body = el("div", "chat-body");
  const inner = el("div", "chat-inner");
  inner.id = "chat-inner";

  const welcome = el("div", "welcome");
  welcome.innerHTML =
    '<div class="w-icon"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>' +
    '<h1>\u767d\u76d2\u4ee3\u7801\u5ba1\u8ba1</h1>' +
    '<p>\u8f93\u5165\u4ed3\u5e93\u8def\u5f84\u6216 Git URL\uff0c\u786e\u8ba4\u5ba1\u8ba1\u914d\u7f6e\u540e\u7531\u8c03\u5ea6\u6d41\u6c34\u7ebf\u81ea\u52a8\u6267\u884c</p>' +
    '<div class="welcome-tips">' +
    '<div class="welcome-tip"><div class="tip-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg></div><strong>\u672c\u5730\u8def\u5f84</strong><span>\u76f4\u63a5\u8f93\u5165\u672c\u5730\u4ed3\u5e93\u76ee\u5f55</span></div>' +
    '<div class="welcome-tip"><div class="tip-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M12 8v4l3 3"/></svg></div><strong>Git URL</strong><span>\u8f93\u5165 Git \u5730\u5740\uff0c\u81ea\u52a8 clone</span></div>' +
    '<div class="welcome-tip"><div class="tip-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 6h16M4 12h16M4 18h7"/></svg></div><strong>\u56fa\u5b9a\u6d41\u6c34\u7ebf</strong><span>\u51c6\u5907\u2192\u6d4b\u7ed8\u2192\u67b6\u6784\u2192\u5ba1\u8ba1\u2192\u62a5\u544a\uff0c\u5404\u9636\u6bb5\u7531\u4e13\u5c5e Agent \u6267\u884c</span></div>' +
    '</div>';
  inner.appendChild(welcome);

  // Health bar
  const healthBar = el("div", "health-bar");
  healthBar.id = "health-bar";
  healthBar.innerHTML = '<div class="health-item loading"><span class="h-dot"></span><span class="h-label">\u68c0\u67e5\u4e2d...</span></div>';
  inner.appendChild(healthBar);

  // Recent tasks
  const recent = el("div", "recent-tasks");
  recent.id = "recent-tasks";
  inner.appendChild(recent);

  body.appendChild(inner);
  main.appendChild(body);
  renderComposer(main);
  loadHealthBar();
  loadRecentTasks(recent);
}

async function loadHealthBar() {
  const bar = document.getElementById("health-bar");
  if (!bar) return;
  const items = [];
  const icoSys = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>';
  const icoDb = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>';
  const icoLlm = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a4 4 0 014 4c0 1.1-.9 2-2 2h-4a2 2 0 01-2-2 4 4 0 014-4z"/><path d="M8 8v6a4 4 0 008 0V8"/><path d="M6 12a6 6 0 0012 0"/><path d="M12 18v4"/></svg>';
  const icoSkill = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 000 1.4l1.6 1.6a1 1 0 001.4 0l3.77-3.77a6 6 0 01-7.94 7.94l-6.91 6.91a2.12 2.12 0 01-3-3l6.91-6.91a6 6 0 017.94-7.94l-3.76 3.76z"/></svg>';
  try {
    const hz = await api("/healthz");
    const ok = hz.status === "ok";
    const degraded = hz.status === "degraded";
    items.push('<div class="health-item ' + (ok ? "ok" : degraded ? "loading" : "err") + '"><span class="h-dot"></span><span class="h-ico">' + icoSys + '</span><span class="h-label">\u7cfb\u7edf</span><span class="h-val">' + esc(enumLabel(HEALTH_LABELS, hz.status, hz.status)) + '</span></div>');
    if (hz.checks && hz.checks.db) items.push('<div class="health-item ' + (hz.checks.db === "ok" ? "ok" : "err") + '"><span class="h-dot"></span><span class="h-ico">' + icoDb + '</span><span class="h-label">\u6570\u636e\u5e93</span><span class="h-val">' + esc(enumLabel(HEALTH_LABELS, hz.checks.db, hz.checks.db)) + '</span></div>');
  } catch { items.push('<div class="health-item err"><span class="h-dot"></span><span class="h-ico">' + icoSys + '</span><span class="h-label">\u7cfb\u7edf</span><span class="h-val">\u4e0d\u53ef\u7528</span></div>'); }
  try {
    const llm = await api("/llm/configs");
    const active = llm.models.find(m => m.is_active);
    items.push('<div class="health-item ok"><span class="h-dot"></span><span class="h-ico">' + icoLlm + '</span><span class="h-label">LLM</span><span class="h-val">' + esc(active ? (active.name||active.model) : "\u672a\u914d\u7f6e") + '</span></div>');
  } catch { items.push('<div class="health-item err"><span class="h-dot"></span><span class="h-ico">' + icoLlm + '</span><span class="h-label">LLM</span><span class="h-val">\u4e0d\u53ef\u7528</span></div>'); }
  try {
    const skills = await api("/skills/list");
    items.push('<div class="health-item ok"><span class="h-dot"></span><span class="h-ico">' + icoSkill + '</span><span class="h-label">\u6280\u80fd</span><span class="h-val">' + skills.length + '</span></div>');
  } catch { items.push('<div class="health-item err"><span class="h-dot"></span><span class="h-ico">' + icoSkill + '</span><span class="h-label">\u6280\u80fd</span></div>'); }
  bar.innerHTML = items.join("");
}

async function loadRecentTasks(container) {
  try {
    const tasks = await api("/tasks?limit=5");
    if (!tasks.length) { container.innerHTML = ""; return; }
    container.innerHTML = '<div class="rt-title">\u6700\u8fd1\u4efb\u52a1</div>'
    for (const t of tasks) {
      const item = el("div", "rt-item");
      const displayId = t.id.length > 12 ? t.id.slice(0, 8) + "\u2026" : t.id;
      item.innerHTML = statusBadge(t.status) + '<span class="rt-id">' + esc(displayId) + '</span><span class="rt-repo">' + esc(repoLabel(t.repo_path)) + '</span><span class="rt-time">' + esc(timeShort(t.created_at)) + '</span>';
      item.onclick = () => location.hash = "/task/" + t.id;
      container.appendChild(item);
    }
  } catch { container.innerHTML = ""; }
}
// === Composer (input bar at bottom) ===
function renderComposer(main) {
  const comp = el("div", "composer");
  comp.innerHTML =
    '<div class="composer-inner">' +
    '<div class="composer-box">' +
    '<textarea id="composer-input" rows="1" placeholder="\u8f93\u5165\u4ed3\u5e93\u8def\u5f84\u6216 Git URL\uff08\u4ec5\u7528\u4e8e\u5b9a\u4f4d\u4ed3\u5e93\uff0c\u975e\u81ea\u7136\u8bed\u8a00\u6307\u4ee4\uff09" autocomplete="off"></textarea>' +
    '<button class="send-btn" id="composer-send" disabled title="\u53d1\u9001"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 19V5M5 12l7-7 7 7"/></svg></button>' +
    '</div></div>' +
    '<div class="composer-hint">Enter \u5f00\u59cb\u914d\u7f6e \u00b7 Shift+Enter \u6362\u884c \u00b7 \u5ba1\u8ba1\u53c2\u6570\u5728\u914d\u7f6e\u5361\u7247\u4e2d\u9009\u62e9</div>';
  main.appendChild(comp);
  const ta = comp.querySelector("#composer-input");
  const btn = comp.querySelector("#composer-send");
  ta.addEventListener("input", () => { ta.style.height = "auto"; ta.style.height = Math.min(ta.scrollHeight, 120) + "px"; btn.disabled = !ta.value.trim(); });
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); if (ta.value.trim()) handleComposerSubmit(ta.value.trim()); }
  });
  btn.onclick = () => { if (ta.value.trim()) handleComposerSubmit(ta.value.trim()); };
  setTimeout(() => ta.focus(), 50);
}

// === Composer submit: start conversational task creation ===
function handleComposerSubmit(text) {
  // Only works from welcome view
  if (state.view !== "welcome") return;
  const inner = app.querySelector("#chat-inner");
  if (!inner) return;
  // Clear welcome content
  const welcome = inner.querySelector(".welcome");
  if (welcome) welcome.remove();
  const health = inner.querySelector("#health-bar");
  if (health) health.remove();
  const recent = inner.querySelector("#recent-tasks");
  if (recent) recent.remove();
  appendUserMessage(inner, text);
  appendConfigCard(inner, text);
  // Clear composer
  const ta = app.querySelector("#composer-input");
  if (ta) { ta.value = ""; ta.style.height = "auto"; app.querySelector("#composer-send").disabled = true; }
}

function appendUserMessage(container, text) {
  const msg = el("div", "msg");
  msg.innerHTML = '<div class="msg-row user"><div class="avatar user">\u4f60</div><div class="msg-content"><div class="msg-bubble">' + esc(text) + "</div></div></div>";
  container.appendChild(msg);
  scrollChat();
}

function appendConfigCard(container, repoPath) {
  const msg = el("div", "msg");
  const content = el("div", "msg-content");
  const avatar = el("div", "avatar system", "\u8c03");
  const row = el("div", "msg-row");
  row.appendChild(avatar);
  row.appendChild(content);
  msg.appendChild(row);

  // Auto-detect repo type
  const isGit = repoPath.startsWith("http") || repoPath.startsWith("git@") || repoPath.endsWith(".git");
  const card = el("div", "config-card");
  card.innerHTML =
    '<div style="font-size:13px;margin-bottom:10px">\u786e\u8ba4\u5ba1\u8ba1\u914d\u7f6e\uff08\u6765\u81ea\u8868\u5355\u5b57\u6bb5\uff0c\u975e AI \u610f\u56fe\u89e3\u6790\uff09\uff0c\u7136\u540e\u5f00\u59cb\u626b\u63cf\uff1a</div>' +
    '<div class="cc-grid">' +
    '<div class="cc-field"><div class="cc-label">\u4ed3\u5e93\u7c7b\u578b <span class="cc-req">*</span></div><select id="cc-repotype"><option value="local"' + (isGit ? "" : " selected") + '>\u672c\u5730\u4ed3\u5e93</option><option value="git"' + (isGit ? " selected" : "") + '>Git \u4ed3\u5e93</option></select></div>' +
    '<div class="cc-field"><div class="cc-label">\u5ba1\u8ba1\u6a21\u5f0f</div><select id="cc-mode"><option value="full_project">\u6574\u9879\u76ee</option><option value="interface">\u6307\u5b9a\u63a5\u53e3</option></select></div>' +
    '<div class="cc-field"><div class="cc-label">\u9879\u76ee\u7c7b\u578b <span class="cc-req">*</span></div><select id="cc-pt"><option value="">\u8bf7\u9009\u62e9</option><option value="toc">ToC</option><option value="tob">ToB</option></select></div>' +
    '<div class="cc-field"><div class="cc-label">\u90e8\u7f72\u7f51\u7edc <span class="cc-req">*</span></div><select id="cc-public"><option value="">\u8bf7\u9009\u62e9</option><option value="true">\u516c\u7f51</option><option value="false">\u5185\u7f51</option></select></div>' +
    '<div class="cc-field"><div class="cc-label">\u7f51\u5173\u9274\u6743</div><select id="cc-gwauth"><option value="authenticated">\u7f51\u5173\u9274\u6743</option><option value="unauthenticated" selected>\u7f51\u5173\u672a\u9274\u6743</option></select></div>' +
    '<div class="cc-field"><div class="cc-label">\u6700\u5927\u8f6e\u6570</div><input id="cc-iter" type="number" value="2000" min="1" max="5000"></div>' +
    '</div>' +
    '<div class="cc-field"><div class="cc-label">\u76ee\u6807\u63a5\u53e3 (interface \u6a21\u5f0f)</div><input id="cc-ifaces" placeholder="/api/user/login, /api/admin/*"></div>' +
    '<div class="cc-field"><div class="cc-label">\u6f0f\u6d1e\u7c7b\u578b</div><input id="cc-vuln-types" placeholder="sqli\uff1bidor\uff1bxss"></div>' +
    '<details class="cc-adv-details"><summary>\u9ad8\u7ea7\u9009\u9879\uff08\u8d85\u65f6\u4e0e\u9884\u7b97\u9650\u5236\uff09</summary>' +
    '<div class="cc-grid" style="margin-top:10px">' +
    '<div class="cc-field"><div class="cc-label">\u8f6f\u8d85\u65f6 (\u79d2)</div><input id="cc-timeout" type="number" value="7200" min="60"></div>' +
    '<div class="cc-field"><div class="cc-label">\u786c\u622a\u6b62 (\u79d2)</div><input id="cc-hard-deadline" type="number" value="28800" min="300"></div>' +
    '<div class="cc-field"><div class="cc-label">\u6700\u5927\u63a5\u53e3\u6570</div><input id="cc-max-ep" type="number" value="5000" min="1"></div>' +
    '<div class="cc-field"><div class="cc-label">\u6700\u5927 LLM \u8c03\u7528</div><input id="cc-max-llm" type="number" value="100000" min="1"></div>' +
    '<div class="cc-field"><div class="cc-label">\u6700\u5927\u5de5\u5177\u8c03\u7528</div><input id="cc-max-tool" type="number" value="500000" min="1"></div>' +
    '<div class="cc-field"><div class="cc-label">\u5355\u63a5\u53e3\u5de5\u5177\u4e0a\u9650</div><input id="cc-max-tool-ep" type="number" value="2000" min="1"></div>' +
    '<div class="cc-field"><div class="cc-label">\u6210\u672c\u9884\u7b97 (\u5206)</div><input id="cc-max-cost" type="number" value="500000" min="1" title="\u767e\u5206\u4e4b\u4e00\u5143=1\u5206"></div>' +
    '</div></details>' +
    '<div class="cc-actions"><button class="btn" id="cc-submit">\u5f00\u59cb\u5ba1\u8ba1</button><button class="btn ghost" id="cc-cancel">\u53d6\u6d88</button></div>' +
    '<div class="cc-err" id="cc-err"></div>';
  content.appendChild(el("div", "msg-name", "\u5ba1\u8ba1\u914d\u7f6e"));
  content.appendChild(card);
  container.appendChild(msg);
  scrollChat();

  card.querySelector("#cc-cancel").onclick = () => { msg.remove(); };
  card.querySelector("#cc-submit").onclick = async () => {
    const err = card.querySelector("#cc-err"); err.innerHTML = "";
    const repoType = card.querySelector("#cc-repotype").value;
    const projType = card.querySelector("#cc-pt").value;
    const isPublic = card.querySelector("#cc-public").value;
    const gatewayAuth = card.querySelector("#cc-gwauth").value;
    const missing = [];
    if (!projType) missing.push("\u9879\u76ee\u7c7b\u578b");
    if (!isPublic) missing.push("\u90e8\u7f72\u7f51\u7edc");
    if (missing.length) { err.innerHTML = "\u8bf7\u9009\u62e9: " + missing.join("\u3001"); return; }
    const body = { repo_path: repoPath, repo_type: repoType, audit_mode: card.querySelector("#cc-mode").value, project_type: projType, is_public: isPublic === "true", gateway_auth: gatewayAuth, max_iterations: parseInt(card.querySelector("#cc-iter").value) || 2000,
      timeout_seconds: parseInt(card.querySelector("#cc-timeout").value) || 7200,
      hard_deadline_seconds: parseInt(card.querySelector("#cc-hard-deadline").value) || 28800,
      max_endpoints: parseInt(card.querySelector("#cc-max-ep").value) || 5000,
      max_llm_calls: parseInt(card.querySelector("#cc-max-llm").value) || 100000,
      max_tool_calls: parseInt(card.querySelector("#cc-max-tool").value) || 500000,
      max_tool_calls_per_endpoint: parseInt(card.querySelector("#cc-max-tool-ep").value) || 2000,
      max_cost_cents: parseInt(card.querySelector("#cc-max-cost").value) || 500000,
    };
    const ifaces = card.querySelector("#cc-ifaces").value.trim();
    if (ifaces) body.target_interfaces = ifaces.split(",").map(s => s.trim()).filter(Boolean);
    const vulnTypes = card.querySelector("#cc-vuln-types").value.trim();
    if (vulnTypes) body.vuln_types = vulnTypes.split(/[;\uFF1B]+/).map(s => s.trim()).filter(Boolean);
    const btn = card.querySelector("#cc-submit"); btn.disabled = true; btn.textContent = "\u521b\u5efa\u4e2d...";
    try {
      const r = await api("/tasks", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(body) });
      location.hash = "/task/" + r.id;
    } catch (e) { err.innerHTML = "\u521b\u5efa\u5931\u8d25: " + esc(e.message); btn.disabled = false; btn.textContent = "\u5f00\u59cb\u5ba1\u8ba1"; }
  };
}

function scrollChat() { if (!state.autoScroll) return; const body = app.querySelector(".chat-body"); if (body) body.scrollTop = body.scrollHeight; }

// === Task view ===
async function renderTaskView(main) {
  // Topbar
  const topbar = el("div", "topbar");
  topbar.innerHTML = '<div class="skeleton skeleton-line" style="width:180px;height:16px;margin:0"></div><div class="skeleton skeleton-line" style="width:120px;height:10px;margin:4px 0 0"></div>';
  main.appendChild(topbar);

  try { state.task = await api("/tasks/" + state.currentTaskId); }
  catch (e) { topbar.innerHTML = '<div class="error-box">\u4efb\u52a1\u4e0d\u5b58\u5728</div>'; return; }

  // Topbar content
  topbar.innerHTML = "";
  const titleWrap = el("div");
  titleWrap.innerHTML = '<div class="tb-title">' + esc(state.task.id) + '</div><div class="tb-sub">' + esc(repoLabel(state.task.repo_path)) + " \u00b7 " + esc(state.task.repo_type || "") + " \u00b7 " + timeShort(state.task.created_at) + "</div>";
  topbar.appendChild(titleWrap);
  topbar.insertAdjacentHTML("beforeend", statusBadge(state.task.status));
  const spacer = el("div", "tb-spacer"); topbar.appendChild(spacer);

  // Actions
  const actions = el("div"); actions.style.cssText = "display:flex;gap:5px";
  if (RUNNING_STATUSES.includes(state.task.status)) {
    const cancelBtn = el("button", "tbtn danger", "\u53d6\u6d88"); cancelBtn.onclick = doCancel; actions.appendChild(cancelBtn);
  }
  if (!RUNNING_STATUSES.includes(state.task.status)) {
    const delBtn = el("button", "tbtn danger", "\u5220\u9664"); delBtn.onclick = doDelete; actions.appendChild(delBtn);
  }
  const reportBtn = el("button", "tbtn", "\u62a5\u544a"); reportBtn.onclick = () => openPanel("report"); actions.appendChild(reportBtn);
  topbar.appendChild(actions);

  // Tab bar
  const tabBar = el("div", "task-tabs");
  const tabs = [
    {key: "chat", label: "\u5bf9\u8bdd"},
    {key: "overview", label: "\u9879\u76ee\u8be6\u60c5"},
    {key: "endpoints", label: "\u63a5\u53e3\u5217\u8868"},
    {key: "findings", label: "\u63a5\u53e3\u6f0f\u6d1e"},
  ];
  for (const t of tabs) {
    const btn = el("button", "task-tab" + (state.taskTab === t.key ? " active" : ""), t.label);
    btn.dataset.tab = t.key;
    btn.id = "task-tab-" + t.key;
    btn.onclick = () => switchTaskTab(t.key);
    tabBar.appendChild(btn);
  }
  main.appendChild(tabBar);

  // Content area
  const content = el("div", "task-content");
  main.appendChild(content);

  // Render active tab
  await renderTaskTab(content);
}

async function switchTaskTab(tabKey) {
  if (state.taskTab === "chat" && tabKey !== "chat") closeSSE();
  state.taskTab = tabKey;
  document.querySelectorAll(".task-tab").forEach(b => {
    b.classList.toggle("active", b.dataset.tab === tabKey);
  });
  const content = document.querySelector(".task-content");
  if (content) {
    content.innerHTML = "";
    await renderTaskTab(content);
  }
}

async function renderTaskTab(content) {
  const tab = state.taskTab;
  if (tab === "chat") await renderTaskChatTab(content);
  else if (tab === "overview") await renderTaskOverviewTab(content);
  else if (tab === "endpoints") await renderTaskEndpointsTab(content);
  else if (tab === "findings") await renderTaskFindingsTab(content);
}

async function renderTaskChatTab(content) {
  const actCol = el("div", "activity-col");

  // Activity head with agent filter + toggles
  const actHead = el("div", "activity-head");
  const filterHTML = '<div class="agent-filter">' +
    '<button data-agent="all" class="active">\u5168\u90e8</button>' +
    '<button data-agent="scheduler">\u8c03\u5ea6</button>' +
    '<button data-agent="recon">\u6d4b\u7ed8</button>' +
    '<button data-agent="arch_audit">\u67b6\u6784</button>' +
    '<button data-agent="audit">\u5ba1\u8ba1</button>' +
    '<button data-agent="endpoint_auditor">\u63a5\u53e3\u5ba1\u8ba1</button>' +
    '<button data-agent="reflection">\u53cd\u601d</button>' +
    '<button data-agent="summary">\u603b\u7ed3</button>' +
    '<button data-agent="report">\u62a5\u544a</button>' +
    '</div>';
  actHead.innerHTML = filterHTML +
    '<div class="ah-spacer"></div>' +
    '<label class="toggle-sw-sm"><input type="checkbox" id="auto-scroll" checked> \u81ea\u52a8\u6eda\u52a8</label>' +
    '<label class="toggle-sw-sm"><input type="checkbox" id="compact-mode" ' + (state.compactMode ? "checked" : "") + '> \u7cbe\u7b80\u663e\u793a</label>';
  actCol.appendChild(actHead);

  const pipeline = el("div", "chat-pipeline");
  pipeline.id = "chat-pipeline";
  actCol.appendChild(pipeline);
  renderChatPipeline(pipeline);

  const live = el("div", "chat-live-status");
  live.id = "chat-live-status";
  live.innerHTML = '<span class="cls-dot"></span><span class="cls-agent">\u7b49\u5f85\u6d41\u6c34\u7ebf\u6d3b\u52a8</span><span class="cls-msg"></span>';
  actCol.appendChild(live);

  // Chat body
  const body = el("div", "chat-body");
  const inner = el("div", "chat-inner");
  inner.id = "chat-inner";
  body.appendChild(inner);
  actCol.appendChild(body);
  content.appendChild(actCol);

  // Hook up agent filters
  state.agentFilter = "all";
  actHead.querySelectorAll(".agent-filter button").forEach(btn => {
    btn.onclick = () => {
      actHead.querySelectorAll(".agent-filter button").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      state.agentFilter = btn.dataset.agent;
      applyAgentFilter();
    };
  });

  // Hook up toggles
  actHead.querySelector("#auto-scroll").onchange = (e) => { state.autoScroll = e.target.checked; };
  state.autoScroll = true;
  actHead.querySelector("#compact-mode").onchange = async (e) => {
    state.compactMode = e.target.checked;
    closeSSE(); inner.innerHTML = ""; state.lastSeq = 0; resetChatStreamState(); await loadEventHistory(inner);
  };

  // Load events
  state.eventCount = 0; state.findingCount = 0; state.endpointCount = 0;
  await loadEventHistory(inner);

  // Async: load counts for tab labels
  loadTabCounts();
}

async function loadTabCounts() {
  try {
    if (!state._statsLoaded) {
      state.findings = await api("/tasks/" + state.currentTaskId + "/findings");
      state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints");
      state._statsLoaded = true;
    }
  } catch {}
  const fTab = document.getElementById("task-tab-findings");
  if (fTab && state.findings.length) fTab.textContent = "\u63a5\u53e3\u6f0f\u6d1e (" + state.findings.length + ")";
  const eTab = document.getElementById("task-tab-endpoints");
  if (eTab && state.endpoints.length) eTab.textContent = "\u63a5\u53e3\u5217\u8868 (" + state.endpoints.length + ")";
}

function applyAgentFilter() {
  const inner = document.getElementById("chat-inner");
  if (!inner) return;
  const filter = state.agentFilter || "all";
  inner.querySelectorAll("[data-agent-tag]").forEach(el => {
    el.style.display = agentMatchesFilter(el.dataset.agentTag, filter) ? "" : "none";
  });
}

function renderChatPipeline(container) {
  if (!container) return;
  const phase = state.latestStage || (state.task && state.task.current_phase) || "";
  let activeIdx = -1;
  for (let i = 0; i < PIPELINE_STEPS.length; i++) {
    if (PIPELINE_STEPS[i][2].includes(phase)) activeIdx = i;
  }
  if (state.task && RUNNING_STATUSES.includes(state.task.status) && activeIdx < 0 && phase) activeIdx = 0;
  let html = "";
  for (let i = 0; i < PIPELINE_STEPS.length; i++) {
    const [key, label] = PIPELINE_STEPS[i];
    const cls = i < activeIdx ? "done" : i === activeIdx ? "active" : "";
    html += '<div class="cp-step ' + cls + '" data-step="' + key + '"><div class="cp-dot"></div><div class="cp-label">' + label + "</div></div>";
    if (i < PIPELINE_STEPS.length - 1) html += '<div class="cp-line' + (i < activeIdx ? " done" : "") + '"></div>';
  }
  container.innerHTML = html;
}

function updateChatLiveUI(evt) {
  const live = document.getElementById("chat-live-status");
  if (!live || !evt) return;
  const agent = resolveEventAgent(evt);
  const etype = evt.type || evt.event_type || "";
  const msg = humanizeEventMessage(evt);
  const m = evt.metadata || {};
  let text = msg;
  if (!text) {
    if (etype === "tool_call") {
      const key = toolBucketKey(agent, eventStage(evt));
      const bucket = state.toolBuckets[key];
      const total = bucket ? Object.values(bucket.tools).reduce((a, b) => a + b, 0) : 1;
      text = "\u5de5\u5177\u8c03\u7528 " + total + " \u6b21";
    } else if (etype === "tool_result") text = (m.tool_name || "\u5de5\u5177") + " \u5b8c\u6210";
    else if (etype === "llm_request") text = (m.iteration != null ? "\u7b2c " + m.iteration + " \u8f6e\u63d0\u793a" : "\u53d1\u9001\u63d0\u793a");
    else if (etype === "llm_response") text = m.is_final ? "\u6700\u7ec8\u8f93\u51fa" : (m.iteration != null ? "\u7b2c " + m.iteration + " \u8f6e\u8f93\u51fa" : "AI \u8f93\u51fa");
    else text = enumLabel(EVENT_TYPE_LABELS, etype, etype);
  }
  const agentEl = live.querySelector(".cls-agent");
  const msgEl = live.querySelector(".cls-msg");
  if (agentEl) agentEl.textContent = agent ? agentLabel(agent) : "\u8c03\u5ea6\u5668";
  if (msgEl) msgEl.textContent = summarizeText(text, 80);
  live.classList.toggle("running", state.task && RUNNING_STATUSES.includes(state.task.status));
  const pipe = document.getElementById("chat-pipeline");
  if (pipe) renderChatPipeline(pipe);
}

const LLM_ROLE_LABELS = { system: "\u7cfb\u7edf", user: "\u7528\u6237", assistant: "\u52a9\u624b", tool: "\u5de5\u5177" };

function formatLlmMessagesBlock(messages) {
  if (!messages || !messages.length) return '<div class="llm-empty">\u65e0\u6d88\u606f\u5185\u5bb9</div>';
  let html = "";
  for (const m of messages) {
    const role = m.role || "?";
    const roleLabel = LLM_ROLE_LABELS[role] || role;
    const content = (m.content || "").trim();
    if (content) {
      html += '<div class="llm-msg"><div class="llm-msg-role">' + esc(roleLabel) + '</div><pre class="llm-msg-body">' + esc(content) + "</pre></div>";
    }
    if (m.tool_calls && m.tool_calls.length) {
      for (const tc of m.tool_calls) {
        html += '<div class="llm-msg"><div class="llm-msg-role">\u5de5\u5177\u8c03\u7528</div><pre class="llm-msg-body">' + esc((tc.name || "tool") + "\n" + (tc.arguments || "")) + "</pre></div>";
      }
    }
  }
  return html || '<div class="llm-empty">\u65e0\u6d88\u606f\u5185\u5bb9</div>';
}

function appendLlmPromptCard(inner, evt) {
  const agent = resolveEventAgent(evt);
  const m = evt.metadata || {};
  const stage = eventStage(evt);
  const iter = m.iteration != null ? "\u7b2c " + m.iteration + " \u8f6e" : "";
  const tools = m.tools_count ? " \u00b7 " + m.tools_count + " \u4e2a\u5de5\u5177" : "";
  const card = el("div", "llm-card llm-prompt llm-highlight");
  card.dataset.agentTag = normalizeAgentTag(agent);
  const phaseChip = stage ? '<span class="llm-phase">' + esc(phaseLabel(stage)) + "</span>" : "";
  card.innerHTML =
    '<div class="llm-head"><span class="llm-icon">\u2193</span><span class="llm-agent">' + esc(agentLabel(agent)) + "</span>" + phaseChip +
    '<span class="llm-title">\u25cf Agent \u8f93\u5165' + (iter ? " \u00b7 " + iter : "") + tools + '</span><span class="llm-chevron">\u25b6</span></div>' +
    '<div class="llm-body">' + formatLlmMessagesBlock(m.messages) + "</div>";
  card.querySelector(".llm-head").onclick = () => card.classList.toggle("open");
  card.classList.add("open");
  inner.appendChild(card);
  scrollChat();
}

function appendLlmOutputCard(inner, evt) {
  const agent = resolveEventAgent(evt);
  const m = evt.metadata || {};
  const stage = eventStage(evt);
  const isFinal = !!m.is_final;
  const iter = m.iteration != null ? "\u7b2c " + m.iteration + " \u8f6e" : "";
  const card = el("div", "llm-card llm-output" + (isFinal ? " llm-final llm-highlight" : ""));
  card.dataset.agentTag = normalizeAgentTag(agent);
  let bodyHtml = "";
  const content = (m.content || evt.message || "").trim();
  if (content) bodyHtml += '<pre class="llm-msg-body">' + esc(content) + "</pre>";
  if (m.tool_calls && m.tool_calls.length) {
    for (const tc of m.tool_calls) {
      bodyHtml += '<div class="llm-msg"><div class="llm-msg-role">\u89c4\u5212\u5de5\u5177</div><pre class="llm-msg-body">' + esc((tc.name || "tool") + "\n" + (tc.arguments || "")) + "</pre></div>";
    }
  }
  if (!bodyHtml) bodyHtml = '<div class="llm-empty">\u65e0\u6587\u672c\u8f93\u51fa</div>';
  const phaseChip = stage ? '<span class="llm-phase">' + esc(phaseLabel(stage)) + "</span>" : "";
  const tok = (m.tokens_in || m.tokens_out) ? '<span class="llm-tok">' + (m.tokens_in || 0) + "/" + (m.tokens_out || 0) + " tok</span>" : "";
  const titleText = isFinal ? "\u25cf Agent \u6700\u7ec8\u8f93\u51fa" : ("AI \u8f93\u51fa" + (iter ? " \u00b7 " + iter : ""));
  card.innerHTML =
    '<div class="llm-head"><span class="llm-icon">\u2191</span><span class="llm-agent">' + esc(agentLabel(agent)) + "</span>" + phaseChip +
    '<span class="llm-title">' + esc(titleText) + "</span>" + tok + '<span class="llm-chevron">\u25b6</span></div>' +
    '<div class="llm-body">' + bodyHtml + "</div>";
  card.querySelector(".llm-head").onclick = () => card.classList.toggle("open");
  if (isFinal) card.classList.add("open");
  inner.appendChild(card);
  scrollChat();
}

function toolBucketKey(agent, stage) {
  return normalizeAgentTag(agent || "system") + "|" + (stage || state.latestStage || "");
}

function renderToolBucket(inner, key) {
  const bucket = state.toolBuckets[key];
  if (!bucket) return;
  const parts = Object.entries(bucket.tools).map(([t, c]) => t + " " + c + " \u6b21");
  const total = Object.values(bucket.tools).reduce((a, b) => a + b, 0);
  const title = total ? ("\u5de5\u5177\u8c03\u7528 " + total + " \u6b21" + (parts.length > 1 ? " \u00b7 " + parts.join(" \u00b7 ") : parts.length === 1 ? " \u00b7 " + parts[0] : "")) : "\u5de5\u5177\u8c03\u7528";
  if (!bucket.el) {
    bucket.el = el("div", "activity-item ai-tool-summary");
    bucket.el.dataset.agentTag = normalizeAgentTag(bucket.agent);
    inner.appendChild(bucket.el);
  }
  const phaseChip = bucket.stage ? '<span class="ai-phase">' + esc(phaseLabel(bucket.stage)) + "</span>" : "";
  bucket.el.innerHTML =
    '<div class="ai-icon">\u2699</div><div class="ai-body"><div class="ai-head"><span class="ai-agent">' + esc(agentLabel(bucket.agent)) +
    "</span>" + phaseChip + '</div><div class="ai-title">' + esc(title) + "</div></div>";
  scrollChat();
}

function bumpToolCount(inner, agent, stage, toolName) {
  const st = stage || state.latestStage || "";
  const key = toolBucketKey(agent, st);
  if (!state.toolBuckets[key]) {
    state.toolBuckets[key] = { agent, stage: st, tools: {}, el: null };
  }
  const bucket = state.toolBuckets[key];
  const t = toolName || "tool";
  bucket.tools[t] = (bucket.tools[t] || 0) + 1;
  renderToolBucket(inner, key);
}

function appendActivityItem(inner, agent, icon, title, detail, phase, etype, isError) {
  const item = el("div", "activity-item" + (isError ? " ai-err" : "") + (etype ? " ai-" + etype.replace(/_/g, "-") : ""));
  const tag = normalizeAgentTag(agent || "system");
  item.dataset.agentTag = tag;
  const phaseChip = phase ? '<span class="ai-phase">' + esc(phaseLabel(phase)) + "</span>" : "";
  let html = '<div class="ai-icon">' + esc(icon) + '</div><div class="ai-body"><div class="ai-head"><span class="ai-agent">' + esc(agentLabel(agent) || "\u7cfb\u7edf") + "</span>" + phaseChip + "</div>";
  html += '<div class="ai-title">' + esc(title) + "</div>";
  if (detail) html += '<div class="ai-detail">' + esc(detail) + "</div>";
  html += "</div>";
  item.innerHTML = html;
  if (detail && detail.length > 100) {
    item.classList.add("collapsible");
    item.onclick = () => item.classList.toggle("open");
  }
  inner.appendChild(item);
  scrollChat();
}

function tryAppendCompactActivity(inner, evt) {
  const etype = evt.type || evt.event_type || "";
  const agent = resolveEventAgent(evt);
  const msg = humanizeEventMessage(evt);
  const m = evt.metadata || {};
  const stage = eventStage(evt);

  if (etype === "tool_call" || etype === "tool_result" || etype === "tool_error") return false;
  if (etype === "feature_start") {
    appendActivityItem(inner, agent, "\u25b8", msg || "\u5b50\u4efb\u52a1\u5f00\u59cb", fmtMetaBrief(m), stage, etype);
    return true;
  }
  if (etype === "decision" || etype === "reasoning") {
    if (msg) appendActivityItem(inner, agent, "\u25ce", msg, "", stage, etype);
    return true;
  }
  if (etype === "endpoint_audit_progress") {
    const total = m.total != null ? m.total : "?";
    const success = m.success != null ? m.success : 0;
    const running = m.running != null ? m.running : 0;
    const pending = m.pending != null ? m.pending : 0;
    const failed = m.failed != null ? m.failed : 0;
    appendActivityItem(inner, agent, "\u2261", `\u63a5\u53e3\u5ba1\u8ba1\u8fdb\u5ea6 ${success}/${total} \u6210\u529f, ${running} \u8fd0\u884c\u4e2d, ${pending} \u7b49\u5f85, ${failed} \u5931\u8d25`, "", stage, etype);
    return true;
  }
  if (etype === "phase_start" || etype === "phase") {
    const ph = stage || agent;
    const label = PHASE_LABELS[ph] || ph || "";
    let detail = msg || (label + " \u5f00\u59cb");
    const brief = fmtMetaBrief(m);
    if (brief) detail += " · " + brief;
    appendActivityItem(inner, agent, "\u25b6", detail, "", ph, etype);
    return true;
  }
  if (etype === "phase_complete" || etype === "recon_done" || etype === "arch_audit_done" || etype === "audit_done" || etype === "report_done") {
    const ph = stage || etype.replace("_done", "");
    const marker = ph + "|" + (msg || etype);
    if (state.seenPhaseMarkers.has(marker)) return false;
    state.seenPhaseMarkers.add(marker);
    let detail = msg || (PHASE_LABELS[ph] || ph) + " 完成";
    const brief = fmtMetaBrief(m);
    if (brief) detail += " · " + brief;
    appendActivityItem(inner, agent || "system", "\u2713", detail, "", ph, etype);
    return true;
  }
  if (etype === "progress") {
    if (m.percentage != null) {
      appendActivityItem(inner, agent || "system", "\u25cf", msg || ("进度 " + m.percentage + "%"), stage ? phaseLabel(stage) : "", stage, etype);
      return true;
    }
    return false;
  }
  if (etype === "reflection_start") {
    appendActivityItem(inner, agent, "\u25ce", "\u5f00\u59cb\u53cd\u601d\u5ba1\u67e5", "", stage || "reflection_vuln", etype);
    return true;
  }
  if (etype === "info" || etype === "warning") {
    if (msg) appendActivityItem(inner, agent, etype === "warning" ? "!" : "i", msg, fmtMetaBrief(m), stage, etype, etype === "warning");
    return true;
  }
  return false;
}

async function loadStatsPanel() {
  const body = document.getElementById("stats-body");
  if (!body) return;
  try {
    let findings = state.findings;
    if (!state._statsLoaded) { try { findings = await api("/tasks/" + state.currentTaskId + "/findings"); state.findings = findings; } catch {} }
    let endpoints = state.endpoints;
    if (!state._statsLoaded) { try { endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); state.endpoints = endpoints; } catch {} }
    let metrics = state.metrics;
    if (!state._statsLoaded) { try { metrics = await api("/tasks/" + state.currentTaskId + "/metrics"); state.metrics = metrics; } catch {} }

    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) { const s = displaySeverity(f); if (sevCounts[s] != null) sevCounts[s]++; }
    const totalFindings = findings.length;
    const llmCalls = metrics && metrics.llm_usage ? metrics.llm_usage.calls : 0;
    const tokens = metrics && metrics.llm_usage ? (metrics.llm_usage.input_tokens + metrics.llm_usage.output_tokens) : 0;

    let html = '<div class="stat-grid">' +
      '<div class="stat-card"><div class="val" style="color:var(--red)">' + totalFindings + '</div><div class="lbl">\u6f0f\u6d1e</div></div>' +
      '<div class="stat-card"><div class="val" style="color:var(--accent)">' + endpoints.length + '</div><div class="lbl">\u63a5\u53e3</div></div>' +
      '<div class="stat-card"><div class="val" style="color:var(--text-dim)">' + llmCalls + '</div><div class="lbl">LLM\u8c03\u7528</div></div>' +
      '<div class="stat-card"><div class="val" style="color:var(--text-dim)">' + (tokens > 1000 ? (tokens/1000).toFixed(1)+"k" : tokens) + '</div><div class="lbl">\u4ee4\u724c\u6570</div></div>' +
      '</div>';

    // Severity bar
    html += '<div class="sev-section"><div class="ss-title">\u4e25\u91cd\u5ea6\u5206\u5e03</div>';
    if (totalFindings > 0) {
      html += '<div class="sev-bar">' + sevBarHtml(sevCounts) + '</div>';
    } else { html += '<div class="sev-bar"></div>'; }
    html += '<div class="sev-legend">' + sevLegendHtml(sevCounts) + '</div></div>';

    // Agent timeline
    if (metrics && metrics.agent_runs && metrics.agent_runs.length) {
      html += '<div class="sev-section"><div class="ss-title">Agent \u8fd0\u884c\u8bb0\u5f55</div><div class="timeline">' +
        metrics.agent_runs.map(r => {
          const dur = r.started_at && r.finished_at ? durationShort(r.started_at, r.finished_at) : "-";
          const running = r.status === "running";
          const dotColor = r.status === "completed" ? "var(--green)" : r.status === "failed" ? "var(--red)" : "var(--accent)";
          return '<div class="tl-item"><div class="tl-dot' + (running ? " running" : "") + '" style="background:' + dotColor + '"></div><div class="tl-role">' + esc(agentLabel(r.agent_role)) + '</div><div class="tl-meta">\u8f6e' + esc(r.rounds) + " \u00b7 \u4ee4\u724c " + esc((r.token_usage||0).toLocaleString()) + " \u00b7 " + esc(dur) + '</div>' + (r.error_msg ? '<div class="tl-meta" style="color:var(--red)">' + esc(r.error_msg) + '</div>' : "") + '</div>';
        }).join("") +
        '</div></div>';
    }

    // Quick actions
    html += '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">' +
      '<button class="tbtn" data-panel="findings">\u63a5\u53e3\u6f0f\u6d1e</button>' +
      '<button class="tbtn" data-panel="endpoints">\u63a5\u53e3\u5217\u8868</button>' +
      '<button class="tbtn" data-panel="metrics">\u8be6\u7ec6\u6307\u6807</button>' +
      '<button class="tbtn" data-panel="llm-calls">LLM \u8c03\u7528</button>' +
      '<button class="tbtn" data-panel="agent-flow">Agent \u6d41\u8f6c</button>' +
      '<button class="tbtn" data-panel="review-log">\u5ba1\u6838\u7559\u75d5</button>' +
      '<button class="tbtn" data-panel="blackboard">\u9ed1\u677f\u4e8b\u5b9e</button>' +
      '<button class="tbtn" data-panel="overview">\u9879\u76ee\u6982\u89c8</button>' +
      '<button class="tbtn" data-panel="report-findings">\u63a8\u4fee\u6e05\u5355</button>' +
      '<button class="tbtn" data-panel="disputes">\u4e89\u8bae</button>' +
      '<button class="tbtn" data-panel="endpoint-tasks">\u5ba1\u8ba1\u961f\u5217</button>' +
      '<button class="tbtn" data-panel="security-profile">\u5b89\u5168\u753b\u50cf</button>' +
      '<button class="tbtn" data-panel="report">\u62a5\u544a</button>' +
      '<button class="tbtn" data-act="download">\u4e0b\u8f7d\u62a5\u544a</button>' +
      '</div>';

    body.innerHTML = html;
    body.querySelectorAll('[data-panel]').forEach(b => { b.onclick = () => openPanel(b.dataset.panel); });
    body.querySelectorAll('[data-act=download]').forEach(b => { b.onclick = downloadReport; });
  state._statsLoaded = true;
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}
async function loadTaskStats() {
  if (state._statsLoaded) return;
  try {
    state.findings = await api("/tasks/" + state.currentTaskId + "/findings");
    const fv = app.querySelector("#chip-f-val"); if (fv) fv.textContent = state.findings.length;
    // Stats panel already loaded by renderTaskView; skip re-call
  } catch {}
  try {
    state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints");
    const ev = app.querySelector("#chip-e-val"); if (ev) ev.textContent = state.endpoints.length;
  } catch {}
}

async function doCancel() {
  if (!confirm("\u786e\u8ba4\u53d6\u6d88\u4efb\u52a1?")) return;
  try { await api("/tasks/" + state.currentTaskId + "/cancel", { method: "POST" }); renderApp(); } catch (e) { alert("\u53d6\u6d88\u5931\u8d25: " + e.message); }
}
async function doExportSession() {
  const checkpoints = [
    { value: "asset_mapping", label: "\u8d44\u4ea7\u6d4b\u7ed8 (asset_mapping)" },
    { value: "arch_audit", label: "\u67b6\u6784\u5ba1\u8ba1 (arch_audit)" },
  ];
  const inner = app.querySelector("#chat-inner");
  if (!inner) { alert("chat-inner not found"); return; }
  const card = el("div", "notice-card");
  card.innerHTML = '<div class="notice-body"><div class="notice-title">\u9009\u62e9\u5bfc\u51fa\u68c0\u67e5\u70b9</div>' +
    '<div class="notice-desc">\u9009\u62e9\u8981\u5bfc\u51fa\u7684\u4f1a\u8bdd\u9636\u6bb5:</div>' +
    '<div class="notice-actions" style="margin-top:8px">' +
    checkpoints.map(cp => '<button class="btn sm cp-btn" data-cp="' + cp.value + '">' + cp.label + '</button>').join("") +
    ' <button class="btn ghost sm cp-cancel">\u53d6\u6d88</button></div></div><div class="notice-clear"></div>';
  inner.appendChild(card);
  scrollChat();
  card.querySelector(".cp-cancel").onclick = () => card.remove();
  card.querySelectorAll(".cp-btn").forEach(btn => {
    btn.onclick = async () => {
      const cp = btn.dataset.cp;
      card.remove();
      try {
        const r = await api("/tasks/" + state.currentTaskId + "/export-session", {
          method: "POST", headers: {"Content-Type":"application/json"},
          body: JSON.stringify({ checkpoint: cp }),
        });
        alert("\u4f1a\u8bdd MD \u5df2\u5bfc\u51fa:\n" + (r.path || ""));
      } catch (e) { alert("\u5bfc\u51fa\u5931\u8d25: " + e.message); }
    };
  });
}
async function doDelete() {
  if (!confirm("\u5220\u9664\u4efb\u52a1 " + state.currentTaskId + "?")) return;
  try { await api("/tasks/" + encodeURIComponent(state.currentTaskId), { method: "DELETE" }); location.hash = "/"; } catch (e) { alert("\u5220\u9664\u5931\u8d25: " + e.message); }
}

// === Event history + SSE ===
async function loadEventHistory(inner) {
  inner.innerHTML = skeletonList(3);
  try {
    resetChatStreamState();
    const params = "after_sequence=0&include_thinking=" + state.includeThinking + "&include_tool_calls=" + state.includeToolCalls;
    const history = await api("/tasks/" + state.currentTaskId + "/events?" + params);
    inner.innerHTML = "";
    let maxSeq = 0, isTerminal = false;
    for (const evt of history) {
      appendEvent(inner, evt);
      if (evt.sequence != null && evt.sequence > maxSeq) maxSeq = evt.sequence;
      if (TERMINAL_EVENTS.includes(evt.event_type || evt.type)) isTerminal = true;
    }
    state.lastSeq = maxSeq;
    // If we have events and task is still running, stream
    if (history.length > 0 && !isTerminal) { openSSE(); return; }
    // If task is terminal with events, show summary
    if (isTerminal && state.task && state.task.status === "completed") { showCompletionSummary(inner); return; }
    // No events at all - show task detail view (findings + endpoints inline)
    if (history.length === 0) { await showTaskDetailNoEvents(inner); return; }
    // Terminal but not completed (cancelled/failed/stuck) - show whatever we have
    if (isTerminal && state.task) {
      const isDone = state.task.status === "completed";
      if (isDone) showCompletionSummary(inner);
      
      else showTaskInfoCard(inner);
    }
  } catch (e) { console.error("loadEventHistory:", e); inner.innerHTML = '<div class="error-box">\u52a0\u8f7d\u5931\u8d25: ' + esc(e.message) + "</div>"; }
}

// === Task detail view when no events (completed/cancelled tasks from CLI) ===
async function showTaskDetailNoEvents(inner) {
  // Load findings + endpoints
  let findings = [], endpoints = [], metrics = null;
  state._statsLoaded = true;
  try { findings = await api("/tasks/" + state.currentTaskId + "/findings"); state.findings = findings; } catch {}
  try { endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); state.endpoints = endpoints; } catch {}
  try { metrics = await api("/tasks/" + state.currentTaskId + "/metrics"); state.metrics = metrics; } catch {}

  const fv = app.querySelector("#chip-f-val"); if (fv) fv.textContent = findings.length;
  const ev = app.querySelector("#chip-e-val"); if (ev) ev.textContent = endpoints.length;

  const t = state.task;

  // If task is stuck in preparing/pending with no worker activity, show a notice
  if ((t.status === "preparing" || t.status === "pending") && !t.worker_heartbeat_at) {
    const notice = el("div", "notice-card");
    notice.innerHTML = '<div class="notice-icon">\u23f3</div>' +
      '<div class="notice-body"><div class="notice-title">\u4efb\u52a1\u7b49\u5f85\u6267\u884c</div>' +
      '<div class="notice-desc">\u8be5\u4efb\u52a1\u5904\u4e8e ' + statusBadge(t.status) + ' \u72b6\u6001\uff0c\u6b63\u5728\u7b49\u5f85\u540e\u53f0\u5de5\u4f5c\u8fdb\u7a0b\u62bd\u53d6\u6267\u884c\u3002\u5982\u679c\u4ee5\u4ec5 Web \u6a21\u5f0f\u8fd0\u884c\uff08\u65e0\u540e\u53f0 Worker\uff09\uff0c\u4efb\u52a1\u5c06\u4fdd\u6301\u7b49\u5f85\u3002\u53ef\u7528 <code>--with-worker</code> \u53c2\u6570\u542f\u52a8\u670d\u52a1\u6765\u5f00\u542f\u540e\u53f0\u6267\u884c\u3002</div></div>' +
      '<div class="notice-actions"><button class="btn sm" id="notice-refresh">\u5237\u65b0\u72b6\u6001</button>' +
      (RUNNING_STATUSES.includes(t.status) ? '<button class="btn ghost sm" id="notice-cancel">\u53d6\u6d88\u4efb\u52a1</button>' : '') +
      '</div>' +
      '<div class="notice-meta">\u521b\u5efa\u4e8e ' + timeShort(t.created_at) + ' \u00b7 \u5df2\u7b49\u5f85 ' + durationShort(t.created_at, null) + '</div>' +
      '<div class="notice-clear"></div>';
    inner.appendChild(notice);
    notice.querySelector("#notice-refresh").onclick = () => renderApp();
    const cancelBtn = notice.querySelector("#notice-cancel");
    if (cancelBtn) cancelBtn.onclick = doCancel;
  }

  // Task info card
  const infoCard = el("div", "summary-card");
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) { const s = displaySeverity(f); if (sevCounts[s] != null) sevCounts[s]++; }
  const llmCalls = metrics && metrics.llm_usage ? metrics.llm_usage.calls : 0;
  const tokens = metrics && metrics.llm_usage ? (metrics.llm_usage.input_tokens + metrics.llm_usage.output_tokens) : 0;

  let infoHtml = '<div class="sum-title">' + statusBadge(t.status) + ' \u4efb\u52a1\u8be6\u60c5</div>';
  infoHtml += '<div class="cfg-row"><span class="cfg-label">\u4ed3\u5e93</span><span class="cfg-value">' + esc(t.repo_path||"") + '</span></div>';
  infoHtml += '<div class="cfg-row"><span class="cfg-label">\u7c7b\u578b</span><span class="cfg-value">' + esc(enumLabel(REPO_TYPE_LABELS, t.repo_type, t.repo_type)) + " \u00b7 " + esc(enumLabel(AUDIT_MODE_LABELS, t.audit_mode, t.audit_mode)) + " \u00b7 " + esc(enumLabel(PROJECT_TYPE_LABELS, t.project_type, t.project_type)) + '</span></div>';
  const gwAuthLabel = { authenticated: "\u7f51\u5173\u9274\u6743", unauthenticated: "\u7f51\u5173\u672a\u9274\u6743" };
  const gwAuth = gwAuthLabel[t.gateway_auth] || gwAuthLabel.unauthenticated;
  infoHtml += '<div class="cfg-row"><span class="cfg-label">\u7f51\u7edc</span><span class="cfg-value">' + (t.is_public ? "\u516c\u7f51" : "\u5185\u7f51") + " \u00b7 " + gwAuth + '</span></div>';
  infoHtml += '<div class="cfg-row"><span class="cfg-label">\u9636\u6bb5</span><span class="cfg-value">' + esc(phaseLabel(t.current_phase) || "-") + (t.failed_phase ? " (\u5931\u8d25\u4e8e " + esc(phaseLabel(t.failed_phase)) + ")" : "") + '</span></div>';
  infoHtml += '<div class="cfg-row"><span class="cfg-label">\u521b\u5efa</span><span class="cfg-value">' + timeShort(t.created_at) + '</span></div>';

  // Stats
  infoHtml += '<div class="stat-grid" style="margin-top:14px">';
  infoHtml += '<div class="stat-card"><div class="val" style="color:var(--red)">' + findings.length + '</div><div class="lbl">\u6f0f\u6d1e</div></div>';
  infoHtml += '<div class="stat-card"><div class="val" style="color:var(--accent)">' + endpoints.length + '</div><div class="lbl">\u63a5\u53e3</div></div>';
  infoHtml += '<div class="stat-card"><div class="val" style="color:var(--text-dim)">' + llmCalls + '</div><div class="lbl">LLM\u8c03\u7528</div></div>';
  infoHtml += '<div class="stat-card"><div class="val" style="color:var(--text-dim)">' + (tokens > 1000 ? (tokens/1000).toFixed(1)+"k" : tokens) + '</div><div class="lbl">\u4ee4\u724c\u6570</div></div>';
  infoHtml += '</div>';

  // Severity distribution
  if (findings.length > 0) {
    infoHtml += '<div class="sev-section" style="margin-top:14px"><div class="ss-title">\u4e25\u91cd\u5ea6\u5206\u5e03</div>';
    infoHtml += '<div class="sev-bar">' + sevBarHtml(sevCounts) + '</div>';
    infoHtml += '<div class="sev-legend">' + sevLegendHtml(sevCounts) + '</div></div>';
  }

  // Actions
  infoHtml += '<div class="sum-actions">';
  infoHtml += '<button class="btn sm" id="detail-findings-btn">\u63a5\u53e3\u6f0f\u6d1e</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-endpoints-btn">\u63a5\u53e3\u5217\u8868</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-security-btn">\u5b89\u5168\u753b\u50cf</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-review-btn">\u5ba1\u6838\u7559\u75d5</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-llm-btn">LLM \u8c03\u7528</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-flow-btn">Agent \u6d41\u8f6c</button>';
  if (metrics) infoHtml += '<button class="btn ghost sm" id="detail-metrics-btn">\u8fd0\u884c\u6307\u6807</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-report-btn">\u62a5\u544a</button>';
  infoHtml += '<button class="btn ghost sm" id="detail-download-btn">\u4e0b\u8f7d\u62a5\u544a</button>';
  infoHtml += '</div>';

  infoCard.innerHTML = infoHtml;
  inner.appendChild(infoCard);

  // Hook up buttons
  infoCard.querySelector("#detail-findings-btn").onclick = () => openPanel("findings");
  infoCard.querySelector("#detail-endpoints-btn").onclick = () => openPanel("endpoints");
  infoCard.querySelector("#detail-security-btn").onclick = () => openPanel("security-profile");
  infoCard.querySelector("#detail-review-btn").onclick = () => openPanel("review-log");
  infoCard.querySelector("#detail-llm-btn").onclick = () => openPanel("llm-calls");
  infoCard.querySelector("#detail-flow-btn").onclick = () => openPanel("agent-flow");
  if (metrics) infoCard.querySelector("#detail-metrics-btn").onclick = () => openPanel("metrics");
  infoCard.querySelector("#detail-report-btn").onclick = () => openPanel("report");
  infoCard.querySelector("#detail-download-btn").onclick = downloadReport;

  // Inline findings list (if any)
  if (findings.length > 0) {
    const affectedEndpoints = groupFindingsByEndpoint(findings, endpoints).length;
    inner.appendChild(el("div", "phase-div", '<span class="pd-label">\u6309\u63a5\u53e3\u67e5\u770b\u6f0f\u6d1e (' + affectedEndpoints + ' \u4e2a\u63a5\u53e3 / ' + findings.length + ' \u4e2a\u6f0f\u6d1e)</span>'));
    const grouped = el("div", "f-list");
    inner.appendChild(grouped);
    renderEndpointFindingGroups(grouped, findings, endpoints);
  }

  // Inline endpoints list (if any)
  if (endpoints.length > 0) {
    inner.appendChild(el("div", "phase-div", '<span class="pd-label">\u63a5\u53e3 (' + endpoints.length + ')</span>'));
    const list = el("div", "ep-list");
    const epFindings = {};
    for (const f of findings) {
      if (!epFindings[f.endpoint_id]) epFindings[f.endpoint_id] = [];
      epFindings[f.endpoint_id].push(f);
    }
    for (const ep of endpoints) {
      const method = (ep.http_method || "GET").toUpperCase();
      const bizDesc = endpointBusinessText(ep, epFindings[ep.id] || []);
      const authMethod = endpointAuthMethodText(ep);
      const item = el("div", "ep-item");
      let epAuthHtml = authBadge(ep.auth_status);
      if (authMethod) epAuthHtml += '<span class="ep-auth-method">' + esc(authMethod) + '</span>';
      if (ep.auth_effective != null) epAuthHtml += '<span class="tag-chip ' + (ep.auth_effective ? "expert" : "reference") + '">' + (ep.auth_effective ? "\u6709\u6548" : "\u65e0\u6548") + '</span>';
      if (ep.auth_bypass_risk) epAuthHtml += '<span class="tag-chip vuln">\u7ed5\u8fc7</span>';
      if (ep.auth_review_status) epAuthHtml += '<span class="tag-chip lang">' + esc(ep.auth_review_status) + '</span>';
      item.innerHTML = '<span class="method ' + method + '">' + esc(method) + '</span><span class="path">' + esc(ep.path) + '</span><span class="ctrl">' + esc(ep.controller||"") + (ep.function_name?"."+esc(ep.function_name):"") + '</span>' + epAuthHtml +
        (bizDesc ? '<span class="ep-biz">\u4e1a\u52a1\uff1a' + esc(bizDesc) + '</span>' : "");
      list.appendChild(item);
    }
    inner.appendChild(list);
  }

  // Agent runs timeline (if any)
  if (metrics && metrics.agent_runs && metrics.agent_runs.length) {
    inner.appendChild(el("div", "phase-div", '<span class="pd-label">Agent \u8fd0\u884c\u8bb0\u5f55</span>'));
    const tl = el("div", "timeline");
    for (const r of metrics.agent_runs) {
      const dur = r.started_at && r.finished_at ? durationShort(r.started_at, r.finished_at) : "-";
      const running = r.status === "running";
      const dotColor = r.status === "completed" ? "var(--green)" : r.status === "failed" ? "var(--red)" : "var(--accent)";
      const item = el("div", "tl-item");
      item.innerHTML = '<div class="tl-dot' + (running?" running":"") + '" style="background:'+dotColor+'"></div><div class="tl-role">' + esc(agentLabel(r.agent_role)) + '</div><div class="tl-meta">\u8f6e' + esc(r.rounds) + " \u00b7 \u4ee4\u724c " + esc((r.token_usage||0).toLocaleString()) + " \u00b7 " + esc(dur) + '</div>' + (r.error_msg?'<div class="tl-meta" style="color:var(--red)">'+esc(r.error_msg)+'</div>':'');
      tl.appendChild(item);
    }
    inner.appendChild(tl);
  }

  // Stats panel already loaded by renderTaskView; skip re-call
}

// === Finding detail card (inline in detail view) ===
function appendFindingDetailCard(inner, f, endpoints) {
  const sev = displaySeverity(f);
  const vulnLabel = f.vuln_name || f.vuln_type || "未知漏洞";
  const card = el("div", "finding-card sev-" + sev);
  const ep = endpoints.find(e => e.id === f.endpoint_id);
  const epLabel = endpointLabel(ep, f.endpoint_id);

  let evHtml = "";
  let evidence = [];
  try { evidence = typeof f.evidence === "string" ? JSON.parse(f.evidence) : (f.evidence || []); } catch {}
  if (Array.isArray(evidence) && evidence.length) {
    evHtml = '<div class="fc-ev">';
    for (const ev of evidence) {
      evHtml += '<div class="fc-ev-line"><span class="fc-ev-file">' + esc(ev.file_path||"") + ":" + esc(ev.line||"") + '</span> [' + esc(ev.sink_key||"") + "] " + esc(ev.taint_flow||"") + '</div>';
      if (ev.code_snippet) evHtml += '<div class="fc-ev-line" style="color:var(--text-mute);padding-left:12px">' + esc(ev.code_snippet) + '</div>';
    }
    evHtml += '</div>';
  }
  let proofHtml = "";
  let proof = [];
  try { proof = typeof f.proof === "string" ? JSON.parse(f.proof) : (f.proof || []); } catch {}
  if (Array.isArray(proof) && proof.length) {
    proofHtml = '<div class="fc-ev"><div class="fc-ev-line" style="color:var(--text)">漏洞证明（源码证明）</div>';
    for (const p of proof.slice(0, 8)) {
      if (p.source || p.sink) proofHtml += '<div class="fc-ev-line"><span class="fc-detail-lbl">source/sink</span> ' + esc(p.source || "") + (p.sink ? " -> " + esc(p.sink) : "") + "</div>";
      if (Array.isArray(p.call_chain) && p.call_chain.length) proofHtml += '<div class="fc-ev-line"><span class="fc-detail-lbl">调用链</span> ' + esc(p.call_chain.map(c => c.function || c.name || "").filter(Boolean).join(" -> ")) + "</div>";
      proofHtml += '<div class="fc-ev-line"><span class="fc-ev-file">' + esc(p.file_path || "") + ":" + esc(p.line || "") + '</span> ' + esc(p.explanation || "") + "</div>";
      if (p.code_snippet) proofHtml += '<div class="fc-ev-line" style="color:var(--text-mute);padding-left:12px">' + esc(p.code_snippet) + "</div>";
    }
    proofHtml += "</div>";
  }
  const bizHtml = (f.business_description ? '<div class="fc-desc"><strong>接口业务：</strong>' + esc(f.business_description) + "</div>" : "");
  const descHtml = (f.description ? '<div class="fc-desc">' + esc(f.description) + "</div>" : "");
  const exploitHtml = (f.exploit_conditions ? '<div class="fc-desc"><strong>利用条件：</strong>' + esc(f.exploit_conditions) + "</div>" : "");
  const pocHtml = (f.poc ? '<div class="fc-ev"><div class="fc-ev-line" style="color:var(--text)">漏洞POC</div><pre class="detail-pre">' + esc(f.poc) + "</pre></div>" : "");
  const fixHtml = (f.fix_suggestion ? '<div class="fc-ev"><div class="fc-ev-line" style="color:var(--text)">修复建议</div><div class="fc-ev-line">' + esc(f.fix_suggestion) + "</div></div>" : "");

  // Status dropdown
  const statusOpts = ["open","confirmed","false_positive","fixed","deferred"];
  let statusSel = '<select class="f-status-sel" data-fid="' + esc(f.id) + '" style="background:var(--panel-2);border:1px solid var(--border);color:var(--text);padding:2px 5px;border-radius:4px;font-size:10px;margin-left:auto">';
  for (const s of statusOpts) statusSel += '<option value="'+s+'"'+(f.status===s?" selected":"")+'>'+esc(VULN_STATUS_LABELS[s]||s)+'</option>';
  statusSel += '</select>';

  // Meta tags for additional fields
  let metaTags = '';
  if (f.maturity === 'experimental') metaTags += '<span class="tag-chip lang">\u8bd5\u9a8c\u6027</span>';
  if (f.sensitive_data_impact) metaTags += '<span class="tag-chip vuln">\u654f\u611f\u6570\u636e</span>';
  if (f.quality_issue_flag) metaTags += '<span class="tag-chip reference">\u8d28\u91cf\u95ee\u9898</span>';
  if (f.original_severity && f.original_severity !== sev) metaTags += '<span class="tag-chip lang">\u521d\u5224:' + esc(sevText(f.original_severity)) + '</span>';
  else if (f.severity && f.final_severity && f.severity !== f.final_severity) metaTags += '<span class="tag-chip lang">\u521d\u5224:' + esc(sevText(f.severity)) + '</span>';

  // Detail rows (shown when expanded)
  let detailHtml = '';
  if (f.risk_adjustment_reason) detailHtml += '<div class="fc-detail-row"><span class="fc-detail-lbl">\u5b9a\u7ea7\u4f9d\u636e</span><span class="fc-detail-val">' + esc(f.risk_adjustment_reason) + '</span></div>';
  if (f.quality_issue_reason) detailHtml += '<div class="fc-detail-row"><span class="fc-detail-lbl">\u8d28\u91cf\u95ee\u9898</span><span class="fc-detail-val">' + esc(f.quality_issue_reason) + '</span></div>';

  card.innerHTML = '<div class="fc-bar"></div><div class="fc-body"><div class="fc-head">' + sevLabel(sev) + '<span class="fc-type">' + esc(vulnLabel) + "</span>" + confidenceBadges(f) + metaTags + statusSel +
    '<span class="fc-ep">' + esc(epLabel) + "</span></div>" +
    bizHtml + descHtml + exploitHtml + (f.business_impact ? '<div class="fc-desc">' + esc(f.business_impact) + '</div>' : '') + proofHtml + pocHtml + fixHtml + evHtml +
    (detailHtml ? '<div class="fc-details">' + detailHtml + '</div>' : '') + "</div>";
  card.onclick = (e) => { if (e.target.tagName === "SELECT") return; card.classList.toggle("open"); };
  inner.appendChild(card);
  scrollChat();

  // Hook up status select
  const sel = card.querySelector(".f-status-sel");
  if (sel) sel.onchange = async () => {
    try { await api("/tasks/" + state.currentTaskId + "/findings/" + encodeURIComponent(sel.dataset.fid), { method: "PATCH", headers: {"Content-Type":"application/json"}, body: JSON.stringify({status: sel.value}) }); } catch(e) { alert("\u66f4\u65b0\u5931\u8d25: " + e.message); }
  };
}

function severityRankValue(sev) {
  return { critical: 5, high: 4, medium: 3, low: 2, info: 1 }[(sev || "info").toLowerCase()] || 0;
}

function highestSeverity(findings) {
  let best = "info";
  for (const f of findings || []) {
    const sev = displaySeverity(f);
    if (severityRankValue(sev) > severityRankValue(best)) best = sev;
  }
  return best;
}

function normalizeJsonList(raw) {
  try {
    const v = typeof raw === "string" ? JSON.parse(raw) : (raw || []);
    return Array.isArray(v) ? v : [];
  } catch { return []; }
}

function findingField(label, value, extraClass) {
  if (value == null || value === "") return "";
  return '<div class="vuln-field ' + (extraClass || "") + '"><div class="vf-label">' + esc(label) + '</div><div class="vf-value">' + esc(value) + '</div></div>';
}

function findingProofHtml(f) {
  const proof = normalizeJsonList(f.proof);
  if (!proof.length) return "";
  let html = '<div class="vuln-field"><div class="vf-label">漏洞证明</div><div class="vf-value">';
  for (const p of proof.slice(0, 10)) {
    const sourceSink = (p.source || p.sink)
      ? '<div class="proof-line"><span>source/sink</span> ' + esc(p.source || "") + (p.sink ? " -> " + esc(p.sink) : "") + '</div>'
      : "";
    const chain = Array.isArray(p.call_chain) && p.call_chain.length
      ? '<div class="proof-line"><span>调用链</span> ' + esc(p.call_chain.map(c => c.function || c.name || "").filter(Boolean).join(" -> ")) + '</div>'
      : "";
    const loc = (p.file_path || p.line)
      ? '<div class="proof-line"><span>源码位置</span> <code>' + esc(p.file_path || "") + ":" + esc(p.line || "") + '</code></div>'
      : "";
    const code = p.code_snippet ? '<pre class="detail-pre">' + esc(p.code_snippet) + '</pre>' : "";
    const explanation = p.explanation ? '<div class="proof-line"><span>说明</span> ' + esc(p.explanation) + '</div>' : "";
    html += '<div class="proof-block">' + sourceSink + chain + loc + explanation + code + '</div>';
  }
  html += '</div></div>';
  return html;
}

function findingDetailFieldsHtml(f) {
  const sev = displaySeverity(f);
  return (
    findingField("接口业务描述", f.business_description) +
    findingField("漏洞名称", f.vuln_name || f.vuln_type || "未知漏洞") +
    findingField("漏洞类型", f.vuln_type) +
    findingField("漏洞描述", f.description) +
    findingField("漏洞等级", sevText(sev)) +
    findingField("利用条件", f.exploit_conditions) +
    findingProofHtml(f) +
    findingField("漏洞POC", f.poc, "mono") +
    findingField("修复建议", f.fix_suggestion)
  );
}

function groupFindingsByEndpoint(findings, endpoints) {
  const epMap = new Map((endpoints || []).map(ep => [String(ep.id), ep]));
  const groups = new Map();
  for (const f of findings || []) {
    const key = f.endpoint_id != null ? String(f.endpoint_id) : "unknown";
    if (!groups.has(key)) groups.set(key, { endpointId: key, endpoint: epMap.get(key), findings: [] });
    groups.get(key).findings.push(f);
  }
  const out = Array.from(groups.values());
  out.sort((a, b) => {
    const ar = severityRankValue(highestSeverity(a.findings));
    const br = severityRankValue(highestSeverity(b.findings));
    if (br !== ar) return br - ar;
    return endpointLabel(a.endpoint, a.endpointId).localeCompare(endpointLabel(b.endpoint, b.endpointId));
  });
  for (const g of out) {
    g.findings.sort((a, b) => severityRankValue(displaySeverity(b)) - severityRankValue(displaySeverity(a)));
  }
  return out;
}

function renderEndpointFindingGroups(container, findings, endpoints) {
  container.innerHTML = "";
  const groups = groupFindingsByEndpoint(findings, endpoints);
  if (!groups.length) {
    container.appendChild(el("div", "empty-state", '<div class="icon">\u2713</div>\u6682\u65e0\u6f0f\u6d1e\u53d1\u73b0'));
    return;
  }
  for (const group of groups) {
    const ep = group.endpoint;
    const epLabel = ep ? (ep.path || "") : endpointLabel(ep, group.endpointId);
    const methodText = (ep && ep.http_method ? ep.http_method : "-").toUpperCase();
    const sev = highestSeverity(group.findings);
    const box = el("div", "endpoint-vuln-group sev-" + sev);
    const ctrl = ep ? ((ep.controller || "") + (ep.function_name ? "." + ep.function_name : "")) : "";
    box.innerHTML =
      '<div class="evg-bar"></div><div class="evg-head">' +
      '<div class="evg-title"><span class="method ' + esc(methodText) + '">' + esc(methodText) + '</span><span class="path">' + esc(epLabel) + '</span></div>' +
      '<div class="evg-meta">' + sevLabel(sev) + '<span>' + group.findings.length + ' 个漏洞</span>' + (ctrl ? '<span>' + esc(ctrl) + '</span>' : '') + '</div></div>';
    const list = el("div", "evg-list");
    for (const f of group.findings) {
      const item = el("details", "vuln-details");
      const vulnLabel = f.vuln_name || f.vuln_type || "未知漏洞";
      const fsev = displaySeverity(f);
      const statusOpts = ["open","confirmed","false_positive","fixed","deferred"];
      let statusSel = '<select class="f-status-sel" data-fid="' + esc(f.id) + '">';
      for (const s of statusOpts) statusSel += '<option value="' + s + '"' + (f.status === s ? " selected" : "") + ">" + esc(VULN_STATUS_LABELS[s] || s) + "</option>";
      statusSel += "</select>";
      item.innerHTML =
        '<summary><span class="vd-main">' + sevLabel(fsev) + '<span class="vd-name">' + esc(vulnLabel) + '</span>' + confidenceBadges(f) +
        (f.vuln_type ? '<span class="tag-chip lang">' + esc(f.vuln_type) + '</span>' : '') +
        '</span>' + statusSel + '</summary>' +
        '<div class="vd-body">' + findingDetailFieldsHtml(f) + '</div>';
      list.appendChild(item);
    }
    box.appendChild(list);
    container.appendChild(box);
  }
  container.querySelectorAll(".f-status-sel").forEach(sel => {
    sel.onchange = async (e) => {
      e.stopPropagation();
      try {
        await api("/tasks/" + state.currentTaskId + "/findings/" + encodeURIComponent(sel.dataset.fid), {
          method: "PATCH",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({status: sel.value})
        });
        const f = state.findings.find(x => x.id === sel.dataset.fid);
        if (f) f.status = sel.value;
      } catch (err) { alert("\u66f4\u65b0\u5931\u8d25: " + err.message); }
    };
    sel.onclick = e => e.stopPropagation();
  });
}

// === Task info card for terminal non-completed tasks with events ===
function showTaskInfoCard(inner) {
  const t = state.task;
  const card = el("div", "summary-card");
  card.innerHTML = '<div class="sum-title">' + statusBadge(t.status) + ' \u4efb\u52a1\u5df2\u7ed3\u675f</div>' +
    '<div class="cfg-row"><span class="cfg-label">\u4ed3\u5e93</span><span class="cfg-value">' + esc(t.repo_path||"") + '</span></div>' +
    '<div class="cfg-row"><span class="cfg-label">\u9636\u6bb5</span><span class="cfg-value">' + esc(t.current_phase||"-") + (t.failed_phase?" (\u5931\u8d25\u4e8e "+esc(t.failed_phase)+")":"") + '</span></div>' +
    '<div class="sum-actions"><button class="btn sm" id="ti-findings">\u63a5\u53e3\u6f0f\u6d1e</button><button class="btn ghost sm" id="ti-endpoints">\u63a5\u53e3\u5217\u8868</button></div>';
  inner.appendChild(card);
  card.querySelector("#ti-findings").onclick = () => openPanel("findings");
  card.querySelector("#ti-endpoints").onclick = () => openPanel("endpoints");
  scrollChat();
}


async function renderTaskOverviewTab(content) {
  content.innerHTML = '<div class="skeleton-card">' + skeletonLines(4) + '</div>' + '<div class="skeleton-card">' + skeletonLines(3) + '</div>';

  // Parallel load
  let overview = null, sp = null, endpoints = [];
  try { overview = await api("/tasks/" + state.currentTaskId + "/overview"); } catch {}
  try { sp = await api("/tasks/" + state.currentTaskId + "/security-profile"); } catch {}
  try { endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); } catch {}

  content.innerHTML = "";

  // Section A: Main summary
  const ov = (overview && overview.overview) || {};
  if (Object.keys(ov).length || sp) {
    const card = el("div", "cfg-card ov-card");
    let html = "<h2>\u9879\u76ee\u6982\u8ff0</h2>";
    if (ov.summary) html += '<div class="ov-summary">' + esc(ov.summary) + "</div>";
    const frameworks = Array.isArray(ov.tech_frameworks) ? ov.tech_frameworks : parseInterfaces(ov.tech_frameworks);
    const modules = Array.isArray(ov.main_modules) ? ov.main_modules : parseInterfaces(ov.main_modules);
    const infoRows = [
      ["\u4e1a\u52a1\u57df", ov.business_domain],
      ["\u9879\u76ee\u7c7b\u578b", ov.project_type_desc],
    ];
    for (const [lbl, val] of infoRows) {
      if (val) html += '<div class="cfg-row"><span class="cfg-label">' + lbl + '</span><span class="cfg-value">' + esc(val) + "</span></div>";
    }
    if (frameworks && frameworks.length) html += '<div class="skill-tags" style="margin:8px 0">' + frameworks.map(t => '<span class="tag-chip lang">' + esc(t) + "</span>").join("") + "</div>";
    if (modules && modules.length) html += '<div class="skill-tags">' + modules.map(t => '<span class="tag-chip">' + esc(t) + "</span>").join("") + "</div>";
    card.innerHTML = html;
    content.appendChild(card);
  }

  // Section B: Feature list (interface groups)
  const ifaces = (overview && overview.interfaces) || [];
  if (ifaces.length) {
    const card = el("div", "cfg-card ov-card");
    card.innerHTML = "<h2>\u529f\u80fd\u5217\u8868 (" + ifaces.length + ")</h2>";
    for (const i of ifaces) {
      const eids = Array.isArray(i.endpoint_ids) ? i.endpoint_ids : parseInterfaces(i.endpoint_ids);
      const row = el("div", "ov-feature-row");
      row.innerHTML = '<div class="ov-feature-head"><span class="sink-key">' + esc(i.function_tag || "-") + "</span>" +
        (i.module_tag ? '<span class="tag-chip lang">' + esc(i.module_tag) + "</span>" : "") +
        '<span class="skill-meta">' + eids.length + " \u4e2a\u63a5\u53e3</span></div>" +
        (i.description ? '<div class="skill-desc">' + esc(i.description) + "</div>" : "");
      card.appendChild(row);
    }
    content.appendChild(card);
  }

  // Section C: Auth conclusions
  if (sp) {
    const card = el("div", "cfg-card ov-card");
    const authMethods = formatAuthMethods(sp.auth_methods || []);
    let html = "<h2>\u9274\u6743\u7ed3\u8bba</h2>";
    html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u6846\u67b6</span><span class="cfg-value">' + esc(sp.auth_framework || "-") + "</span></div>";
    html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u673a\u5236</span><span class="cfg-value">' + esc(sp.auth_mechanism || "-") + "</span></div>";
    if (authMethods) html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u65b9\u6cd5</span><span class="cfg-value">' + esc(authMethods) + "</span></div>";
    if (sp.reflection_status) html += '<div class="cfg-row"><span class="cfg-label">\u53cd\u601d\u72b6\u6001</span><span class="cfg-value"><span class="badge ' + esc(sp.reflection_status) + '">' + esc(enumLabel(REFLECTION_STATUS_LABELS, sp.reflection_status, sp.reflection_status)) + "</span></span></div>";
    if (sp.summary) html += '<div class="skill-desc" style="margin:8px 0">' + esc(sp.summary) + "</div>";
    card.innerHTML = html;
    content.appendChild(card);
  }

  // Section D: Input filter
  if (sp && (sp.has_global_input_filter || sp.input_filter_conclusion)) {
    const card = el("div", "cfg-card ov-card");
    let html = "<h2>\u8f93\u5165\u8fc7\u6ee4\u7ed3\u8bba</h2>";
    html += '<div class="cfg-row"><span class="cfg-label">\u5168\u5c40\u8f93\u5165\u8fc7\u6ee4</span><span class="cfg-value">' + (sp.has_global_input_filter ? "\u662f" : "\u5426") + "</span></div>";
    if (sp.filter_effective != null) html += '<div class="cfg-row"><span class="cfg-label">\u8fc7\u6ee4\u6709\u6548</span><span class="cfg-value">' + (sp.filter_effective ? "\u662f" : "\u5426") + "</span></div>";
    if (sp.filter_review_status) html += '<div class="cfg-row"><span class="cfg-label">\u5ba1\u6838\u72b6\u6001</span><span class="cfg-value">' + esc(sp.filter_review_status) + "</span></div>";
    if (sp.input_filter_conclusion) html += '<div class="detail-block"><div class="detail-lbl">\u8be6\u7ec6\u7ed3\u8bba</div><pre class="detail-pre">' + esc(fmtJson(sp.input_filter_conclusion)) + "</pre></div>";
    card.innerHTML = html;
    content.appendChild(card);
  }

  // Section E: Output filter
  if (sp && (sp.has_global_output_filter || sp.output_filter_conclusion)) {
    const card = el("div", "cfg-card ov-card");
    let html = "<h2>\u8f93\u51fa\u8fc7\u6ee4\u7ed3\u8bba</h2>";
    html += '<div class="cfg-row"><span class="cfg-label">\u5168\u5c40\u8f93\u51fa\u8fc7\u6ee4</span><span class="cfg-value">' + (sp.has_global_output_filter ? "\u662f" : "\u5426") + "</span></div>";
    if (sp.output_filter_conclusion) html += '<div class="detail-block"><div class="detail-lbl">\u8be6\u7ec6\u7ed3\u8bba</div><pre class="detail-pre">' + esc(fmtJson(sp.output_filter_conclusion)) + "</pre></div>";
    card.innerHTML = html;
    content.appendChild(card);
  }

  // Section F: Endpoint stats
  if (endpoints.length) {
    const card = el("div", "cfg-card ov-card");
    const authCounts = {};
    let bypassCount = 0;
    for (const ep of endpoints) {
      const s = normAuthStatus(ep.auth_status);
      authCounts[s] = (authCounts[s] || 0) + 1;
      if (ep.auth_bypass_risk) bypassCount++;
    }
    let html = "<h2>\u63a5\u53e3\u7edf\u8ba1</h2>";
    html += '<div class="ov-stat-grid">';
    html += '<div class="ov-stat"><div class="val">' + endpoints.length + '</div><div class="lbl">\u603b\u63a5\u53e3</div></div>';
    html += '<div class="ov-stat"><div class="val" style="color:var(--red)">' + (authCounts.auth || 0) + '</div><div class="lbl">\u9274\u6743</div></div>';
    html += '<div class="ov-stat"><div class="val" style="color:var(--green)">' + (authCounts.unauth || 0) + '</div><div class="lbl">\u672a\u9274\u6743</div></div>';
    html += '<div class="ov-stat"><div class="val" style="color:var(--amber)">' + bypassCount + '</div><div class="lbl">\u7ed5\u8fc7\u98ce\u9669</div></div>';
    html += "</div>";
    card.innerHTML = html;
    content.appendChild(card);
  }

  if (!content.children.length) {
    content.appendChild(el("div", "", emptyStateHtml("doc", "暂无项目详情数据", "资产测绘完成后生成")));
  }
}

async function renderTaskEndpointsTab(content) {
  content.innerHTML = skeletonList(4);

  let endpoints = [], findings = [];
  try { endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); state.endpoints = endpoints; } catch {}
  try { findings = await api("/tasks/" + state.currentTaskId + "/findings"); state.findings = findings; } catch {}
  state._statsLoaded = true;

  content.innerHTML = "";
  if (!endpoints.length) {
    content.appendChild(el("div", "", emptyStateHtml("list", "暂无接口数据", "资产测绘完成后自动生成接口列表")));
    return;
  }

  // Build finding counts per endpoint
  const epFindings = {};
  for (const f of findings) {
    if (!epFindings[f.endpoint_id]) epFindings[f.endpoint_id] = [];
    epFindings[f.endpoint_id].push(f);
  }

  // Toolbar: search + filters
  const toolbar = el("div", "ep-toolbar");
  toolbar.innerHTML = '<input type="text" id="ep-search" class="ep-search" placeholder="\u641c\u7d22\u8def\u5f84/\u63a7\u5236\u5668...">' +
    '<div class="ep-filters">' +
    AUTH_FILTER_TABS.map(([key, label]) => '<button class="ep-filter-btn' + (key === "all" ? " active" : "") + '" data-filter="' + key + '">' + label + '</button>').join("") +
    "</div>";
  content.appendChild(toolbar);

  // Endpoint list
  const list = el("div", "ep-table");
  content.appendChild(list);

  function renderList() {
    const search = (document.getElementById("ep-search") || {}).value || "";
    const activeFilter = toolbar.querySelector(".ep-filter-btn.active");
    const filter = activeFilter ? activeFilter.dataset.filter : "all";
    list.innerHTML = "";

    const filtered = endpoints.filter(ep => {
      const epF = epFindings[ep.id] || [];
      const bizDesc = endpointBusinessText(ep, epF);
      const authMethod = endpointAuthMethodText(ep);
      const authEvidence = endpointAuthEvidenceText(ep);
      if (search) {
        const s = search.toLowerCase();
        const haystack = [
          ep.path, ep.controller, ep.function_name, ep.description,
          bizDesc, ep.auth_type, authMethod, authEvidence,
        ].map(v => String(v || "").toLowerCase()).join(" ");
        if (!haystack.includes(s)) return false;
      }
      const epAuth = normAuthStatus(ep.auth_status);
      if (filter === "auth" && epAuth !== "auth") return false;
      if (filter === "unauth" && epAuth !== "unauth") return false;
      if (filter === "vuln" && !(epFindings[ep.id] && epFindings[ep.id].length)) return false;
      if (filter === "bypass" && !ep.auth_bypass_risk) return false;
      return true;
    });

    // Table header
    list.innerHTML = '<div class="ep-row ep-row-header">' +
      '<span class="ep-cell-method">\u65b9\u6cd5</span>' +
      '<span class="ep-cell-path">\u8def\u5f84</span>' +
      '<span class="ep-cell-biz">\u4e1a\u52a1\u63cf\u8ff0</span>' +
      '<span class="ep-cell-ctrl">\u63a7\u5236\u5668</span>' +
      '<span class="ep-cell-auth">\u9274\u6743</span>' +
      '<span class="ep-cell-auth-method">\u9274\u6743\u65b9\u5f0f</span>' +
      '<span class="ep-cell-vuln">\u6f0f\u6d1e</span>' +
      "</div>";

    for (const ep of filtered) {
      const method = (ep.http_method || "GET").toUpperCase();
      const epF = epFindings[ep.id] || [];
      const maxSev = epF.length ? highestSeverity(epF) : "";
      const bizDesc = endpointBusinessText(ep, epF);
      const authMethod = endpointAuthMethodText(ep);
      const authEvidence = endpointAuthEvidenceText(ep);
      const row = el("div", "ep-row ep-row-data");
      row.innerHTML = '<span class="ep-cell-method"><span class="method ' + method + '">' + esc(method) + "</span></span>" +
        '<span class="ep-cell-path">' + esc(ep.path) + "</span>" +
        '<span class="ep-cell-biz">' + esc(bizDesc || "-") + "</span>" +
        '<span class="ep-cell-ctrl">' + esc(ep.controller || "") + (ep.function_name ? "." + esc(ep.function_name) : "") + "</span>" +
        '<span class="ep-cell-auth">' +
        authBadge(ep.auth_status) +
        (ep.auth_effective != null ? '<span class="tag-chip ' + (ep.auth_effective ? "expert" : "reference") + '">' + (ep.auth_effective ? "\u6709\u6548" : "\u65e0\u6548") + "</span>" : "") +
        (ep.auth_bypass_risk ? '<span class="tag-chip vuln">\u7ed5\u8fc7</span>' : "") +
        "</span>" +
        '<span class="ep-cell-auth-method">' + esc(authMethod || "-") + "</span>" +
        '<span class="ep-cell-vuln">' + (epF.length ? sevLabel(maxSev) + ' <span style="color:var(--text-mute)">' + epF.length + "</span>" : '<span style="color:var(--text-mute)">-</span>') + "</span>";

      // Expandable detail
      const detail = el("div", "ep-row-detail");
      let detailHtml = "";
      if (bizDesc) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">\u63a5\u53e3\u4e1a\u52a1</span><span>' + esc(bizDesc) + "</span></div>";
      if (ep.description) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">\u63cf\u8ff0</span><span>' + esc(ep.description) + "</span></div>";
      if (ep.file_path) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">\u4f4d\u7f6e</span><span class="ep-detail-val">' + esc(ep.file_path) + (ep.start_line ? ":" + ep.start_line : "") + "</span></div>";
      if (ep.auth_type) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">\u9274\u6743\u7c7b\u578b</span><span>' + esc(ep.auth_type) + "</span></div>";
      if (authMethod) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">\u9274\u6743\u65b9\u5f0f</span><span>' + esc(authMethod) + "</span></div>";
      if (authEvidence) detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">鉴权证据</span><span class="ep-detail-val auth-evidence">' + esc(authEvidence).replace(/\n/g, "<br>") + "</span></div>";
      // GitNexus 调用图追溯证据(平铺 trace 优先,兼容存量 rule_engine.evidence 嵌套结构)
      const evObj = ep.auth_evidence && typeof ep.auth_evidence === "object" ? ep.auth_evidence : {};
      const ruleEv = (evObj.trace && typeof evObj.trace === "object" ? evObj.trace : null) ||
        (evObj.rule_engine && evObj.rule_engine.evidence) || null;
      if (ruleEv && ruleEv.source === "gitnexus_calls") {
        detailHtml += '<div class="ep-detail-row"><span class="ep-detail-lbl">调用图追溯</span><span class="ep-detail-val auth-evidence">' +
          esc((ruleEv.auth_class ? ruleEv.auth_class + "." : "") + ruleEv.auth_method + "()" +
          (ruleEv.failure_behavior ? " → " + ruleEv.failure_behavior : "") +
          (ruleEv.handler_file ? " @ " + ruleEv.handler_file + (ruleEv.handler_line ? ":" + ruleEv.handler_line : "") : "")) +
          "</span></div>";
      }
      if (epF.length) {
        detailHtml += '<div class="ep-detail-vulns">';
        for (const f of epF) {
          detailHtml += '<div class="ep-vuln-item">' + sevLabel(displaySeverity(f)) + '<span class="fi-type">' + esc(f.vuln_name || f.vuln_type) + "</span>" +
            runStatusBadge(f.status) + "</div>";
        }
        detailHtml += "</div>";
      }
      detail.innerHTML = detailHtml;
      detail.style.display = "none";
      row.onclick = () => {
        const isVisible = detail.style.display !== "none";
        detail.style.display = isVisible ? "none" : "block";
        row.classList.toggle("expanded", !isVisible);
      };

      list.appendChild(row);
      list.appendChild(detail);
    }

    if (!filtered.length) {
      list.innerHTML = '<div class="empty-sm">\u65e0\u5339\u914d\u63a5\u53e3</div>';
    }
  }

  // Hook up search + filters
  const searchInput = toolbar.querySelector("#ep-search");
  if (searchInput) searchInput.oninput = renderList;
  toolbar.querySelectorAll(".ep-filter-btn").forEach(btn => {
    btn.onclick = () => {
      toolbar.querySelectorAll(".ep-filter-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      renderList();
    };
  });

  renderList();
}

async function renderTaskFindingsTab(content) {
  content.innerHTML = skeletonList(3);

  let findings = [];
  try { findings = await api("/tasks/" + state.currentTaskId + "/findings"); state.findings = findings; } catch {}
  if (!state.endpoints.length) { try { state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); } catch {} }
  state._statsLoaded = true;

  content.innerHTML = "";
  if (!findings.length) {
    content.appendChild(el("div", "", emptyStateHtml("check", "暂无漏洞发现", "审计完成后将在此展示发现的漏洞")));
    return;
  }

  // Summary stats
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) { const s = displaySeverity(f); if (sevCounts[s] != null) sevCounts[s]++; }
  const summary = el("div", "cfg-card");
  summary.style.cssText = "margin-bottom:12px;padding:12px 16px";
  summary.innerHTML = '<div class="ov-stat-grid">' +
    '<div class="ov-stat"><div class="val" style="color:var(--red)">' + findings.length + '</div><div class="lbl">\u603b\u6f0f\u6d1e</div></div>' +
    '<div class="ov-stat"><div class="val" style="color:var(--red)">' + (sevCounts.critical + sevCounts.high) + '</div><div class="lbl">\u4e25\u91cd/\u9ad8\u5371</div></div>' +
    '<div class="ov-stat"><div class="val">' + (sevCounts.medium + sevCounts.low) + '</div><div class="lbl">\u4e2d\u4f4e\u5371</div></div>' +
    '<div class="ov-stat"><div class="val">' + findings.filter(f => f.status === "open").length + '</div><div class="lbl">\u5f85\u5904\u7406</div></div>' +
    '</div>';
  content.appendChild(summary);

  // Severity filter tabs
  const tabs = el("div", "config-tabbar"); tabs.style.cssText = "padding:0 0 10px;border:none;flex-wrap:wrap";
  const sevFilters = SEV_FILTER_TABS;
  let activeSev = "all";
  for (const [key, label] of sevFilters) {
    const count = key === "all" ? findings.length : findings.filter(f => displaySeverity(f) === key).length;
    const b = el("button", "config-tab" + (activeSev === key ? " active" : ""), label + " (" + count + ")");
    b.onclick = () => {
      activeSev = key;
      tabs.querySelectorAll(".config-tab").forEach(x => x.classList.remove("active"));
      b.classList.add("active");
      renderList();
    };
    tabs.appendChild(b);
  }
  content.appendChild(tabs);

  const flist = el("div", "f-list");
  content.appendChild(flist);

  function renderList() {
    let list = findings;
    if (activeSev !== "all") list = list.filter(f => displaySeverity(f) === activeSev);
    renderEndpointFindingGroups(flist, list, state.endpoints);
  }

  renderList();
}

function openSSE() {
  closeSSE(true);
  const url = API + "/tasks/" + state.currentTaskId + "/stream?after_sequence=" + state.lastSeq + "&include_thinking=" + state.includeThinking + "&include_tool_calls=" + state.includeToolCalls;
  const es = new EventSource(url); state.eventSource = es;
  const inner = app.querySelector("#chat-inner");
  const handle = (dataStr) => {
    let evt; try { evt = JSON.parse(dataStr); } catch { return; }
    const etype = evt.type || evt.event_type || "";
    if (etype === "heartbeat") { resetHeartbeat(); return; }
    state.reconnectAttempts = 0; resetHeartbeat(); removeReconnectBanner();
    appendEvent(inner, evt);
    if (evt.sequence != null && evt.sequence > state.lastSeq) state.lastSeq = evt.sequence;
    if (TERMINAL_EVENTS.includes(etype)) {
      closeSSE(true);
      if (etype === "task_complete") showCompletionSummary(inner);
    }
  };
  es.onopen = () => { state.reconnectAttempts = 0; resetHeartbeat(); removeReconnectBanner(); };
  es.onmessage = (e) => handle(e.data);
  const types = ["heartbeat","task_start","task_complete","task_error","task_cancel","task_stuck","phase_start","phase_complete","recon_done","arch_audit_done","audit_done","report_done","llm_request","llm_response","thinking_start","thinking_token","thinking_end","reasoning","decision","tool_call","tool_result","tool_error","finding_new","finding_update","finding_verified","finding_false_positive","reflection_start","reflection_result","reflection_dispute","progress","info","warning","error","phase","feature_start"];
  for (const t of types) es.addEventListener(t, (e) => handle(e.data));
  es.onerror = () => {
    if (state._sseClosing) { state._sseClosing = false; return; }
    closeSSE(true);
    scheduleReconnect();
  };
  resetHeartbeat();
}
function closeSSE(intentional) {
  state._sseClosing = intentional !== false;
  if (state.eventSource) { state.eventSource.close(); state.eventSource = null; }
  if (state.heartbeatTimer) { clearTimeout(state.heartbeatTimer); state.heartbeatTimer = null; }
}
function resetHeartbeat() {
  if (state.heartbeatTimer) clearTimeout(state.heartbeatTimer);
  // 后端每秒发 heartbeat;此处 3 分钟兜底,仅防连接僵死
  state.heartbeatTimer = setTimeout(() => { closeSSE(true); scheduleReconnect(); }, 180000);
}
function scheduleReconnect() {
  if (state.reconnectAttempts >= 5) { const inner = app.querySelector("#chat-inner"); if (inner) inner.appendChild(el("div","error-box","连接失败，请刷新页面")); removeReconnectBanner(); return; }
  state.reconnectAttempts++;
  const delay = Math.min(1000 * Math.pow(2, state.reconnectAttempts - 1), 16000);
  showReconnectBanner(state.reconnectAttempts, delay);
  setTimeout(() => { if (state.view === "task") openSSE(); }, delay);
}
function showReconnectBanner(attempt, delayMs) {
  let banner = app.querySelector("#reconnect-banner");
  if (!banner) {
    banner = el("div", "reconnect-banner");
    banner.id = "reconnect-banner";
    const main = app.querySelector(".main");
    if (main) main.insertBefore(banner, main.firstChild);
  }
  let secs = Math.ceil((delayMs || 1000) / 1000);
  banner.innerHTML = "↻ 连接断开，第 " + attempt + " 次重连 · <span class='reconnect-countdown'>" + secs + "s</span> 后自动重试";
  if (state._reconnectTimer) clearInterval(state._reconnectTimer);
  const cdEl = banner.querySelector(".reconnect-countdown");
  state._reconnectTimer = setInterval(() => {
    secs--;
    if (cdEl && cdEl.isConnected) cdEl.textContent = Math.max(secs, 0) + "s";
    if (secs <= 0) clearInterval(state._reconnectTimer);
  }, 1000);
}
function removeReconnectBanner() {
  const banner = app.querySelector("#reconnect-banner");
  if (banner) banner.remove();
}

// === Event -> chat message rendering ===
function appendEvent(inner, evt) {
  if (!inner) return;
  const etype = evt.type || evt.event_type || "";
  if (etype === "heartbeat") return;
  if (shouldSkipEvent(evt)) return;
  if (COMPACT_HIDDEN.includes(etype)) {
    trackStageFromEvent(evt);
    return;
  }
  trackStageFromEvent(evt);
  const agent = resolveEventAgent(evt);
  const msg = humanizeEventMessage(evt);
  const m = evt.metadata || {};
  const stage = eventStage(evt);
  state.eventCount++;

  if (etype === "llm_request") {
    const iter = m.iteration != null ? m.iteration : 0;
    const st = eventStage(evt) || state.latestStage || "";
    const key = st + "|" + iter + "|req";
    if (state.seenLlmKeys.has(key)) return;
    state.seenLlmKeys.add(key);
    if (state.compactMode && iter > 1) {
      updateChatLiveUI(evt);
      renderChatPipeline(document.getElementById("chat-pipeline"));
      return;
    }
    appendLlmPromptCard(inner, evt);
    updateChatLiveUI(evt);
    renderChatPipeline(document.getElementById("chat-pipeline"));
    return;
  }
  if (etype === "llm_response") {
    if (!m.is_final && state.compactMode) {
      updateChatLiveUI(evt);
      return;
    }
    const st = eventStage(evt) || state.latestStage || "";
    const key = st + "|" + (m.iteration || 0) + "|res|" + (m.is_final ? "final" : "mid");
    if (state.seenLlmKeys.has(key)) return;
    state.seenLlmKeys.add(key);
    appendLlmOutputCard(inner, evt);
    updateChatLiveUI(evt);
    renderChatPipeline(document.getElementById("chat-pipeline"));
    return;
  }

  if (etype === "tool_call") {
    bumpToolCount(inner, agent, stage, m.tool_name || "tool");
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "tool_result" || etype === "tool_error") {
    updateChatLiveUI(evt);
    return;
  }

  if (etype === "progress") {
    if (m.percentage != null) updateProgress(inner, m.percentage, msg);
    if (state.compactMode && tryAppendCompactActivity(inner, evt)) {
      updateChatLiveUI(evt);
      renderChatPipeline(document.getElementById("chat-pipeline"));
      return;
    }
    updateChatLiveUI(evt);
    return;
  }
  if (state.compactMode && tryAppendCompactActivity(inner, evt)) {
    updateChatLiveUI(evt);
    renderChatPipeline(document.getElementById("chat-pipeline"));
    return;
  }

  // Thinking: 精简模式下不展示
  if (etype.startsWith("thinking_")) {
    updateChatLiveUI(evt);
    return;
  }

  // Phase start: divider + agent message
  if (etype === "phase_start" || etype === "phase") {
    const ph = stage || agent;
    const displayAgent = resolveEventAgent(evt, agent);
    const label = PHASE_LABELS[ph] || ph || "";
    appendPhaseDivider(inner, label);
    let detail = msg || (label + " \u5f00\u59cb...");
    const brief = fmtMetaBrief(m);
    if (brief) detail += (detail ? " \u00b7 " : "") + brief;
    appendAgentMessage(inner, displayAgent, detail, displayAgent, ph);
    updateChatLiveUI(evt);
    return;
  }

  // Phase complete
  if (etype === "phase_complete") {
    const displayAgent = resolveEventAgent(evt, agent);
    let text = msg || "";
    const brief = fmtMetaBrief(m);
    if (brief) text += (text ? " \u00b7 " : "") + brief;
    if (text) appendAgentMessage(inner, displayAgent, text, displayAgent, stage);
    updateChatLiveUI(evt);
    return;
  }

  // Finding: rich card
  if (etype === "finding_new" || etype === "finding_update" || etype === "finding_verified" || etype === "finding_false_positive") {
    state.findingCount++;
    const fv = app.querySelector("#chip-f-val"); if (fv) fv.textContent = state.findingCount;
    appendFindingCard(inner, { type: etype, agent, msg, m });
    // Refresh stats panel if visible
    if (etype === "finding_new") { state._statsLoaded = false; loadStatsPanel(); }
    updateChatLiveUI(evt);
    return;
  }

  // Reflection
  if (etype === "reflection_result") {
    appendAgentMessage(inner, "reflection", msg || m.reflection_conclusion || "\u53cd\u601d\u5b8c\u6210", "reflection");
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "reflection_dispute") {
    const banner = el("div", "dispute-banner");
    banner.innerHTML = "\u26a0 \u4e89\u8bae\u9879: " + esc(m.target_type || "") + " \u2014 " + esc(m.verdict || "") + (m.reflection_suggestion ? " \u2014 " + esc(m.reflection_suggestion) : "");
    inner.appendChild(banner);
    scrollChat();
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "reflection_start") {
    appendAgentMessage(inner, "reflection", "\u5f00\u59cb\u53cd\u601d\u5ba1\u67e5...", "reflection");
    updateChatLiveUI(evt);
    return;
  }

  // Task lifecycle
  if (etype === "task_start") {
    const isRetry = m.reason === "auto_retry";
    const prefix = isRetry ? "\u26a0 \u81ea\u52a8\u91cd\u8bd5\u00b7 " : "";
    appendSchedulerMessage(inner, prefix + (msg || "\u8c03\u5ea6\u5668\u5df2\u63a5\u624b\u4efb\u52a1"));
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "task_complete") {
    appendSchedulerMessage(inner, msg || "\u4efb\u52a1\u6267\u884c\u5b8c\u6210");
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "task_error") {
    appendErrorMessage(inner, msg || "\u5ba1\u8ba1\u5931\u8d25", m.reason || m.error || "");
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "task_stuck") {
    appendErrorMessage(inner, msg || "\u4efb\u52a1\u5361\u4f4f", m.reason || "");
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "task_cancel") {
    appendSchedulerMessage(inner, "\u4efb\u52a1\u5df2\u53d6\u6d88");
    updateChatLiveUI(evt);
    return;
  }

  // Scheduler phase milestones
  if (etype === "recon_done" || etype === "arch_audit_done" || etype === "audit_done" || etype === "report_done") {
    const ph = stage || etype.replace("_done", "");
    const displayAgent = resolveEventAgent(evt, agent);
    appendAgentMessage(inner, displayAgent, (msg || phaseLabel(ph) + " \u5b8c\u6210"), displayAgent, ph);
    updateChatLiveUI(evt);
    return;
  }

  // Generic info / decision / reasoning
  if (etype === "info" || etype === "warning" || etype === "error") {
    if (msg) appendAgentMessage(inner, agent || "system", msg, agent);
    updateChatLiveUI(evt);
    return;
  }
  if (etype === "decision" || etype === "reasoning" || etype === "feature_start") {
    if (msg) appendAgentMessage(inner, agent, msg, agent);
    updateChatLiveUI(evt);
    return;
  }

  // Fallback: show as agent message
  if (msg) appendAgentMessage(inner, agent, msg, agent, evt.phase);
  updateChatLiveUI(evt);
}

function createThinkingBlock(inner, agent) {
  const block = el("div", "thinking-block");
  block.innerHTML = '<div class="tb-label">' + esc(agentLabel(agent)) + " \u601d\u8003\u4e2d</div>";
  inner.appendChild(block);
  scrollChat();
  return block;
}

function createToolCard(inner, agent, toolName, toolInput, etype, preOutput, isError) {
  const card = el("div", "tool-card");
  card.dataset.agentTag = normalizeAgentTag(agent);
  const head = el("div", "tc-head");
  head.innerHTML = '<span class="tc-agent">' + esc(agentLabel(agent)) + '</span><span class="tc-icon">\u25b6</span><span class="tc-name">' + esc(toolName || "tool") + "</span>";
  const dur = el("span", "tc-dur"); head.appendChild(dur);
  card.appendChild(head);
  if (toolInput || preOutput) {
    const body = el("div", "tc-body");
    if (toolInput) { const inDiv = el("div", "tc-in"); inDiv.innerHTML = '<div class="tc-lbl">\u8f93\u5165</div>' + esc(typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput, null, 2)); body.appendChild(inDiv); }
    if (preOutput) { const outDiv = el("div", "tc-out"); outDiv.innerHTML = '<div class="tc-lbl">' + (isError ? "\u9519\u8bef" : "\u8f93\u51fa") + "</div>" + esc(typeof preOutput === "string" ? preOutput : JSON.stringify(preOutput, null, 2)); body.appendChild(outDiv); }
    card.appendChild(body);
  }
  head.onclick = () => card.classList.toggle("open");
  inner.appendChild(card);
  scrollChat();
  return { card, dur };
}

function appendToolResult(toolRef, output, isError, durationMs) {
  if (!toolRef || !toolRef.card) return;
  let body = toolRef.card.querySelector(".tc-body");
  if (!body) { body = el("div", "tc-body"); toolRef.card.appendChild(body); }
  const outDiv = el("div", "tc-out");
  outDiv.innerHTML = '<div class="tc-lbl">' + (isError ? "\u9519\u8bef" : "\u8f93\u51fa") + "</div>" + esc(typeof output === "string" ? output : JSON.stringify(output, null, 2));
  body.appendChild(outDiv);
  if (durationMs != null && toolRef.dur) toolRef.dur.textContent = (durationMs / 1000).toFixed(1) + "s";
  scrollChat();
}

function appendPhaseDivider(inner, label) {
  const div = el("div", "phase-div");
  div.innerHTML = '<span class="pd-line"></span><span class="pd-label">' + esc(label) + "</span><span class='pd-line'></span>";
  inner.appendChild(div);
  scrollChat();
}

function appendAgentMessage(inner, agent, text, agentOverride, phase) {
  const msg = el("div", "msg");
  const a = agentOverride || agent;
  const label = agentLabel(a);
  const initial = (label || a || "?").charAt(0);
  const tag = normalizeAgentTag(a);
  const phaseChip = phase ? '<span class="msg-phase">' + esc(phaseLabel(phase)) + "</span>" : "";
  msg.dataset.agentTag = tag;
  msg.innerHTML = '<div class="msg-row"><div class="avatar ' + esc(tag) + " " + esc(a) + '">' + esc(initial) + '</div><div class="msg-content"><div class="msg-head"><span class="msg-name">' + esc(label) + "</span>" + phaseChip + '</div><div class="msg-bubble">' + esc(text) + "</div></div></div>";
  inner.appendChild(msg);
  scrollChat();
}

function appendSchedulerMessage(inner, text) {
  const msg = el("div", "msg");
  msg.dataset.agentTag = "scheduler";
  msg.innerHTML = '<div class="msg-row"><div class="avatar scheduler">\u8c03</div><div class="msg-content"><div class="msg-name">' + esc(agentLabel("scheduler")) + '</div><div class="msg-bubble" style="background:var(--bg-2);color:var(--text-dim)">' + esc(text) + "</div></div></div>";
  inner.appendChild(msg);
  scrollChat();
}

function appendSystemMessage(inner, text) {
  const msg = el("div", "msg");
  msg.dataset.agentTag = "system";
  msg.innerHTML = '<div class="msg-row"><div class="avatar system">\u7cfb</div><div class="msg-content"><div class="msg-name">\u7cfb\u7edf</div><div class="msg-bubble" style="background:var(--bg-2);color:var(--text-dim)">' + esc(text) + "</div></div></div>";
  inner.appendChild(msg);
  scrollChat();
}

function appendErrorMessage(inner, text, detail) {
  const msg = el("div", "msg");
  msg.innerHTML = '<div class="msg-row"><div class="avatar system">!</div><div class="msg-content"><div class="msg-bubble" style="background:var(--red-bg);border-color:var(--red-bd);color:var(--red)">' + esc(text) + (detail ? '<div style="font-size:11px;margin-top:4px;opacity:0.8">' + esc(detail) + "</div>" : "") + "</div></div></div>";
  inner.appendChild(msg);
  scrollChat();
}

function appendFindingCard(inner, data) {
  const m = data.m;
  const sev = (m.final_severity || m.severity || "info");
  const vulnType = m.vuln_name || m.vuln_type || "\u672a\u77e5\u6f0f\u6d1e";
  const endpoint = m.endpoint_path || m.endpoint || ("#" + (m.endpoint_id || ""));
  const desc = data.msg || m.description || "";
  const card = el("div", "finding-card sev-" + sev);
  let evHtml = "";
  const evidence = m.evidence || [];
  if (Array.isArray(evidence) && evidence.length) {
    evHtml = '<div class="fc-ev">';
    for (const ev of evidence.slice(0, 8)) evHtml += '<div class="fc-ev-line"><span class="fc-ev-file">' + esc(ev.file_path || "") + ":" + esc(ev.line || "") + '</span> [' + esc(ev.sink_key || "") + "] " + esc(ev.taint_flow || "") + "</div>";
    if (evidence.length > 8) evHtml += '<div class="fc-ev-line">... +' + (evidence.length - 8) + "</div>";
    evHtml += "</div>";
  }
  const pocHtml = m.poc ? '<div class="fc-ev"><div class="fc-ev-line" style="color:var(--text)">漏洞POC</div><pre class="detail-pre">' + esc(m.poc) + "</pre></div>" : "";
  const bizHtml = m.business_description ? '<div class="fc-desc"><strong>接口业务：</strong>' + esc(m.business_description) + "</div>" : "";
  const exploitHtml = m.exploit_conditions ? '<div class="fc-desc"><strong>利用条件：</strong>' + esc(m.exploit_conditions) + "</div>" : "";
  const fixHtml = m.fix_suggestion ? '<div class="fc-desc"><strong>修复建议：</strong>' + esc(m.fix_suggestion) + "</div>" : "";
  card.innerHTML = '<div class="fc-bar"></div><div class="fc-body"><div class="fc-head">' + sevLabel(sev) + '<span class="fc-type">' + esc(vulnType) + "</span>" + confidenceBadges(m) + '<span class="fc-ep">' + esc(endpoint) + "</span></div>" + bizHtml + (desc ? '<div class="fc-desc">' + esc(desc) + "</div>" : "") + exploitHtml + pocHtml + fixHtml + evHtml + "</div>";
  card.onclick = () => card.classList.toggle("open");
  inner.appendChild(card);
  scrollChat();
}

function updateProgress(inner, pct, label) {
  let wrap = inner.querySelector(".progress-wrap");
  if (!wrap) { wrap = el("div", "progress-wrap"); wrap.innerHTML = '<div class="progress-bar"><div class="fill" style="width:0%"></div></div><div class="progress-label"></div>'; inner.appendChild(wrap); }
  wrap.querySelector(".fill").style.width = pct + "%";
  if (label) wrap.querySelector(".progress-label").textContent = label + " (" + pct + "%)";
  else wrap.querySelector(".progress-label").textContent = pct + "%";
  scrollChat();
}

async function showCompletionSummary(inner) {
  // Load stats (skip if already loaded)
  if (!state._statsLoaded) {
    state._statsLoaded = true;
    try { state.findings = await api("/tasks/" + state.currentTaskId + "/findings"); } catch {}
    try { state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints"); } catch {}
    try { state.metrics = await api("/tasks/" + state.currentTaskId + "/metrics"); } catch {}
  }

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of state.findings) { const s = displaySeverity(f); if (sevCounts[s] != null) sevCounts[s]++; }

  const llmCalls = state.metrics ? (state.metrics.llm_usage ? state.metrics.llm_usage.calls : 0) : 0;
  const tokens = state.metrics ? (state.metrics.llm_usage ? (state.metrics.llm_usage.input_tokens + state.metrics.llm_usage.output_tokens) : 0) : 0;

  const card = el("div", "summary-card");
  card.innerHTML =
    '<div class="sc-title">\u2705 \u5ba1\u8ba1\u5b8c\u6210</div>' +
    '<div class="sc-stats">' +
    '<div class="sc-stat"><div class="val" style="color:var(--red)">' + state.findings.length + '</div><div class="lbl">\u6f0f\u6d1e</div></div>' +
    '<div class="sc-stat"><div class="val" style="color:var(--accent)">' + state.endpoints.length + '</div><div class="lbl">\u63a5\u53e3</div></div>' +
    '<div class="sc-stat"><div class="val" style="color:var(--text-dim)">' + llmCalls + '</div><div class="lbl">LLM\u8c03\u7528</div></div>' +
    '<div class="sc-stat"><div class="val" style="color:var(--text-dim)">' + (tokens > 1000 ? (tokens / 1000).toFixed(1) + "k" : tokens) + '</div><div class="lbl">\u4ee4\u724c\u6570</div></div>' +
    "</div>" +
    '<div class="sc-sev">' +
    '<div class="sc-sev-item critical"><span class="n">' + sevCounts.critical + '</span><span class="t">' + sevText("critical") + '</span></div>' +
    '<div class="sc-sev-item high"><span class="n">' + sevCounts.high + '</span><span class="t">' + sevText("high") + '</span></div>' +
    '<div class="sc-sev-item medium"><span class="n">' + sevCounts.medium + '</span><span class="t">' + sevText("medium") + '</span></div>' +
    '<div class="sc-sev-item low"><span class="n">' + sevCounts.low + '</span><span class="t">' + sevText("low") + '</span></div>' +
    '<div class="sc-sev-item info"><span class="n">' + sevCounts.info + '</span><span class="t">' + sevText("info") + '</span></div>' +
    "</div>" +
    '<div style="display:flex;gap:8px"><button class="btn sm" id="sum-findings">\u67e5\u770b\u63a5\u53e3\u6f0f\u6d1e</button><button class="btn ghost sm" id="sum-report">\u67e5\u770b\u62a5\u544a</button><button class="btn ghost sm" id="sum-download">\u4e0b\u8f7d\u62a5\u544a</button></div>';
  inner.appendChild(card);
  scrollChat();

  card.querySelector("#sum-findings").onclick = () => openPanel("findings");
  card.querySelector("#sum-report").onclick = () => openPanel("report");
  card.querySelector("#sum-download").onclick = downloadReport;

  // Update topbar chips
  const fv = app.querySelector("#chip-f-val"); if (fv) fv.textContent = state.findings.length;
  const ev = app.querySelector("#chip-e-val"); if (ev) ev.textContent = state.endpoints.length;
}

// === Side panel ===
function openPanel(type) {
  state.panelOpen = true; state.panelType = type;
  renderSidePanel(app.querySelector(".main"));
}
function closePanel() {
  state.panelOpen = false; state.panelType = null;
  const p = app.querySelector(".side-panel"); if (p) p.remove();
}
function renderSidePanel(main) {
  if (!main) return;
  const existing = main.querySelector(".side-panel"); if (existing) existing.remove();
  const panel = el("div", "side-panel open");
  main.appendChild(panel);
  const head = el("div", "sp-head");
  const titles = { findings: "\u63a5\u53e3\u6f0f\u6d1e", endpoints: "\u63a5\u53e3\u5217\u8868", report: "\u5ba1\u8ba1\u62a5\u544a", metrics: "\u8fd0\u884c\u6307\u6807", "llm-calls": "LLM \u8c03\u7528\u8be6\u60c5", "agent-flow": "Agent \u6d41\u8f6c", "task-info": "\u4efb\u52a1\u4fe1\u606f", "security-profile": "\u5b89\u5168\u753b\u50cf", "review-log": "\u5ba1\u6838\u7559\u75d5", blackboard: "\u9ed1\u677f\u4e8b\u5b9e", overview: "\u9879\u76ee\u6982\u89c8", "report-findings": "\u53ef\u76f4\u63a5\u63a8\u4fee\u6e05\u5355", disputes: "\u4e89\u8bae / \u5f85\u4eba\u5de5\u590d\u6838", "endpoint-tasks": "\u6f0f\u6d1e\u5ba1\u8ba1\u961f\u5217" };
  head.innerHTML = "<h3>" + (titles[state.panelType] || "") + '</h3><button class="sp-close">\u00d7</button>';
  panel.appendChild(head);
  head.querySelector(".sp-close").onclick = closePanel;
  const body = el("div", "sp-body");
  panel.appendChild(body);

  if (state.panelType === "findings") renderPanelFindings(body);
  else if (state.panelType === "endpoints") renderPanelEndpoints(body);
  else if (state.panelType === "report") renderPanelReport(body);
  else if (state.panelType === "metrics") renderPanelMetrics(body);
  else if (state.panelType === "llm-calls") renderPanelLLMCalls(body);
  else if (state.panelType === "agent-flow") renderPanelAgentFlow(body);
  else if (state.panelType === "task-info") renderPanelTaskInfo(body);
  else if (state.panelType === "security-profile") renderPanelSecurityProfile(body);
  else if (state.panelType === "review-log") renderPanelReviewLog(body);
  else if (state.panelType === "blackboard") renderPanelBlackboard(body);
  else if (state.panelType === "overview") renderPanelOverview(body);
  else if (state.panelType === "report-findings") renderPanelReportFindings(body);
  else if (state.panelType === "disputes") renderPanelDisputes(body);
  else if (state.panelType === "endpoint-tasks") renderPanelEndpointTasks(body);
}

async function renderPanelTaskInfo(body) {
  body.innerHTML = skeletonList(3);
  try {
    const t = state.task || await api("/tasks/" + state.currentTaskId);
    state.task = t;
    body.innerHTML = "";
    const card = el("div", "cfg-card");
    const ifaces = parseInterfaces(t.target_interfaces);
    const gwAuth = { authenticated: "\u7f51\u5173\u9274\u6743", unauthenticated: "\u7f51\u5173\u672a\u9274\u6743" };
    let html = "<h2>\u4efb\u52a1\u4fe1\u606f</h2>";
    const rows = [
      ["\u4efb\u52a1 ID", t.id], ["\u4ed3\u5e93", t.repo_path], ["\u7c7b\u578b", enumLabel(REPO_TYPE_LABELS, t.repo_type, t.repo_type) + " / " + enumLabel(AUDIT_MODE_LABELS, t.audit_mode, t.audit_mode)],
      ["\u9879\u76ee", enumLabel(PROJECT_TYPE_LABELS, t.project_type, t.project_type) + " / " + (t.is_public ? "\u516c\u7f51" : "\u5185\u7f51")],
      ["\u7f51\u5173\u9274\u6743", gwAuth[t.gateway_auth] || gwAuth.unauthenticated],
      ["\u76ee\u6807\u63a5\u53e3", ifaces.length ? ifaces.join(", ") : "-"],
      ["\u72b6\u6001", ""], ["\u9636\u6bb5", phaseLabel(t.current_phase) + (t.failed_phase ? " (\u5931\u8d25: "+phaseLabel(t.failed_phase)+")" : "") + (t.last_successful_phase ? " / \u4e0a\u6b21: "+phaseLabel(t.last_successful_phase) : "")],
      ["\u521b\u5efa\u65f6\u95f4", timeShort(t.created_at)],
      ["\u5de5\u4f5c\u8fdb\u7a0b", t.lease_owner || "-"], ["\u5fc3\u8df3", timeShort(t.worker_heartbeat_at)],
      ["\u79df\u7ea6\u5230\u671f", timeShort(t.lease_expires_at)], ["\u4e8b\u4ef6\u5e8f\u5217", String(t.event_sequence||0)],
      ["\u91cd\u8bd5", (t.retry_count||0) + "/" + (t.max_retries||0)], ["\u4e0b\u6b21\u91cd\u8bd5", timeShort(t.next_retry_at)],
    ];
    for (const [lbl, val] of rows) {
      if (lbl === "\u72b6\u6001") html += '<div class="cfg-row"><span class="cfg-label">' + lbl + '</span><span class="cfg-value">' + statusBadge(t.status) + '</span></div>';
      else html += '<div class="cfg-row"><span class="cfg-label">' + lbl + '</span><span class="cfg-value">' + esc(String(val)) + '</span></div>';
    }
    html += '<h2 style="margin-top:16px">\u9884\u7b97\u9650\u5236</h2>';
    const budgets = [
      ["\u6700\u5927\u8f6e\u6570", t.max_iterations], ["\u8f6f\u8d85\u65f6", fmtSec(t.timeout_seconds)],
      ["\u786c\u622a\u6b62", fmtSec(t.hard_deadline_seconds)], ["\u6700\u5927\u63a5\u53e3", t.max_endpoints],
      ["\u6700\u5927 LLM", t.max_llm_calls], ["\u6700\u5927\u5de5\u5177", t.max_tool_calls],
      ["\u5355\u63a5\u53e3\u5de5\u5177", t.max_tool_calls_per_endpoint], ["\u6210\u672c\u9884\u7b97", fmtCents(t.max_cost_cents)],
    ];
    for (const [lbl, val] of budgets) html += '<div class="cfg-row"><span class="cfg-label">' + lbl + '</span><span class="cfg-value">' + esc(String(val)) + '</span></div>';
    card.innerHTML = html;
    body.appendChild(card);
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelSecurityProfile(body) {
  body.innerHTML = skeletonList(3);
  try {
    const sp = await api("/tasks/" + state.currentTaskId + "/security-profile");
    body.innerHTML = "";
    const card = el("div", "cfg-card");
    const stack = (sp.tech_stack || []).join(", ") || "-";
    let html = "<h2>\u5b89\u5168\u753b\u50cf</h2>";
    html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u6846\u67b6</span><span class="cfg-value">' + esc(sp.auth_framework||"-") + '</span></div>';
    html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u673a\u5236</span><span class="cfg-value">' + esc(sp.auth_mechanism||"-") + '</span></div>';
    const authMethods = formatAuthMethods(sp.auth_methods || []);
    if (authMethods) html += '<div class="cfg-row"><span class="cfg-label">\u9274\u6743\u65b9\u6cd5</span><span class="cfg-value">' + esc(authMethods) + '</span></div>';
    html += '<div class="cfg-row"><span class="cfg-label">\u6280\u672f\u6808</span><span class="cfg-value">' + esc(stack) + '</span></div>';
    html += '<div class="cfg-row"><span class="cfg-label">\u5168\u5c40\u8f93\u5165\u8fc7\u6ee4</span><span class="cfg-value">' + (sp.has_global_input_filter ? "\u662f" : "\u5426") + '</span></div>';
    html += '<div class="cfg-row"><span class="cfg-label">\u5168\u5c40\u8f93\u51fa\u8fc7\u6ee4</span><span class="cfg-value">' + (sp.has_global_output_filter ? "\u662f" : "\u5426") + '</span></div>';
    if (sp.filter_effective != null) html += '<div class="cfg-row"><span class="cfg-label">\u8fc7\u6ee4\u6709\u6548</span><span class="cfg-value">' + (sp.filter_effective ? "\u662f" : "\u5426") + '</span></div>';
    if (sp.summary) html += '<div class="skill-desc" style="margin:12px 0">' + esc(sp.summary) + '</div>';
    if (sp.input_filter_conclusion) html += '<div class="detail-block"><div class="detail-lbl">\u8f93\u5165\u8fc7\u6ee4\u7ed3\u8bba</div><pre class="detail-pre">' + esc(fmtJson(sp.input_filter_conclusion)) + '</pre></div>';
    if (sp.output_filter_conclusion) html += '<div class="detail-block"><div class="detail-lbl">\u8f93\u51fa\u8fc7\u6ee4\u7ed3\u8bba</div><pre class="detail-pre">' + esc(fmtJson(sp.output_filter_conclusion)) + '</pre></div>';
    if (sp.filter_review_reason) html += '<div class="detail-block"><div class="detail-lbl">\u8fc7\u6ee4\u5ba1\u6838\u7406\u7531</div><div class="skill-desc">' + esc(sp.filter_review_reason) + '</div></div>';
    if (sp.filter_review_status) html += '<div class="cfg-row"><span class="cfg-label">\u8fc7\u6ee4\u5ba1\u6838\u72b6\u6001</span><span class="cfg-value">' + esc(sp.filter_review_status) + '</span></div>';
    if (sp.filter_review_evidence_grade) html += '<div class="cfg-row"><span class="cfg-label">\u8bc1\u636e\u7b49\u7ea7</span><span class="cfg-value">' + esc(sp.filter_review_evidence_grade) + '</span></div>';
    if (sp.filter_review_evidence) html += '<div class="detail-block"><div class="detail-lbl">\u8fc7\u6ee4\u5ba1\u6838\u8bc1\u636e</div><pre class="detail-pre">' + esc(fmtJson(sp.filter_review_evidence)) + '</pre></div>';
    if (sp.reflection_status) html += '<div class="cfg-row"><span class="cfg-label">\u53cd\u601d\u72b6\u6001</span><span class="cfg-value"><span class="badge ' + esc(sp.reflection_status) + '">' + esc(enumLabel(REFLECTION_STATUS_LABELS, sp.reflection_status, sp.reflection_status)) + '</span></span></div>';
    if (sp.reflection_feedback) html += '<div class="detail-block"><div class="detail-lbl">\u53cd\u601d\u53cd\u9988</div><pre class="detail-pre">' + esc(fmtJson(sp.reflection_feedback)) + '</pre></div>';
    card.innerHTML = html;
    body.appendChild(card);
  } catch (e) {
    body.innerHTML = emptyStateHtml("doc", "暂无安全画像", "资产测绘阶段完成后生成");
  }
}

async function renderPanelReviewLog(body) {
  body.innerHTML = skeletonList(3);
  try {
    const logs = await api("/tasks/" + state.currentTaskId + "/review-log?limit=200");
    body.innerHTML = "";
    if (!logs.length) { body.appendChild(el("div", "", emptyStateHtml("doc", "暂无审核留痕"))); return; }
    const table = el("table", "data-table");
    table.innerHTML = '<thead><tr><th>\u9636\u6bb5</th><th>\u5bf9\u8c61\u7c7b\u578b</th><th>\u5bf9\u8c61 ID</th><th>\u88c1\u5b9a</th><th>\u5b57\u6bb5\u53d8\u66f4</th><th>\u8bc1\u636e\u7b49\u7ea7</th><th>\u65f6\u95f4</th></tr></thead>';
    const tb = el("tbody");
    for (const r of logs) {
      const tr = el("tr");
      const fieldChange = r.field_changed ? esc(r.field_changed) + ": " + esc(r.original_value) + " \u2192 " + esc(r.revised_value) : "-";
      tr.innerHTML = '<td>' + esc(phaseLabel(r.stage)) + '</td><td>' + esc(enumLabel(TARGET_TYPE_LABELS, r.target_type, r.target_type)) + '</td><td class="id-cell">' + esc(r.target_id) + '</td><td><span class="badge ' + (r.verdict === "agree" ? "completed" : r.verdict === "dispute" ? "failed" : "pending") + '">' + esc(enumLabel(VERDICT_LABELS, r.verdict, r.verdict || "-")) + '</span></td><td style="font-size:11px">' + fieldChange + '</td><td>' + esc(enumLabel(EVIDENCE_GRADE_LABELS, r.evidence_grade, r.evidence_grade || "-")) + '</td><td>' + esc(timeShort(r.created_at)) + '</td>';
      tb.appendChild(tr);
      if (r.reason) {
        const detailTr = el("tr");
        detailTr.innerHTML = '<td colspan="7" style="font-size:11px;color:var(--text-dim);padding-left:16px">\u539f\u56e0: ' + esc(r.reason) + '</td>';
        tb.appendChild(detailTr);
      }
    }
    table.appendChild(tb);
    body.appendChild(table);
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelBlackboard(body) {
  body.innerHTML = skeletonList(3);
  try {
    const facts = await api("/tasks/" + state.currentTaskId + "/blackboard");
    body.innerHTML = "";
    if (!facts.length) { body.appendChild(el("div", "", emptyStateHtml("doc", "暂无黑板事实"))); return; }
    for (const f of facts) {
      const row = el("div", "sink-row");
      row.innerHTML = '<div class="sink-head"><span class="sink-key">' + esc(enumLabel(BLACKBOARD_KIND_LABELS, f.kind, f.kind)) + '</span><span class="tag-chip lang">\u8bc1\u636e:' + esc(enumLabel(EVIDENCE_GRADE_LABELS, f.evidence_grade, f.evidence_grade||"")) + '</span><span class="skill-meta">\u5199\u5165\u8005: ' + esc(agentLabel(f.written_by)||f.written_by||"") + '</span></div>' +
        '<div class="sink-name">' + esc(f.name||"") + '</div>' +
        '<div class="sink-conclusion">' + esc(f.conclusion||"") + '</div>' +
        (f.scope_vuln_types && f.scope_vuln_types.length ? '<div class="skill-tags">' + f.scope_vuln_types.map(t => '<span class="tag-chip vuln">' + esc(t) + '</span>').join("") + '</div>' : '');
      body.appendChild(row);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelOverview(body) {
  body.innerHTML = skeletonList(3);
  try {
    const data = await api("/tasks/" + state.currentTaskId + "/overview");
    body.innerHTML = "";
    const ov = data.overview || {};
    const ifaces = data.interfaces || [];
    if (!Object.keys(ov).length && !ifaces.length) {
      body.appendChild(el("div", "", emptyStateHtml("doc", "暂无项目概览")));
      return;
    }
    if (Object.keys(ov).length) {
      const card = el("div", "cfg-card");
      const modules = Array.isArray(ov.main_modules) ? ov.main_modules : parseInterfaces(ov.main_modules);
      const frameworks = Array.isArray(ov.tech_frameworks) ? ov.tech_frameworks : parseInterfaces(ov.tech_frameworks);
      let html = "<h2>\u9879\u76ee\u6982\u89c8</h2>";
      html += '<div class="cfg-row"><span class="cfg-label">\u4e1a\u52a1\u57df</span><span class="cfg-value">' + esc(ov.business_domain||"-") + '</span></div>';
      html += '<div class="cfg-row"><span class="cfg-label">\u9879\u76ee\u7c7b\u578b</span><span class="cfg-value">' + esc(ov.project_type_desc||"-") + '</span></div>';
      if (ov.summary) html += '<div class="skill-desc" style="margin:8px 0">' + esc(ov.summary) + '</div>';
      if (frameworks.length) html += '<div class="skill-tags" style="margin:6px 0">' + frameworks.map(t => '<span class="tag-chip lang">' + esc(t) + '</span>').join("") + '</div>';
      if (modules.length) html += '<div class="skill-tags" style="margin:6px 0">' + modules.map(t => '<span class="tag-chip">' + esc(t) + '</span>').join("") + '</div>';
      if (ov.created_at) html += '<div class="skill-meta">' + timeShort(ov.created_at) + '</div>';
      card.innerHTML = html;
      body.appendChild(card);
    }
    if (ifaces.length) {
      const sec = el("div", "cfg-card");
      sec.innerHTML = "<h2>\u63a5\u53e3\u5206\u7ec4 (" + ifaces.length + ")</h2>";
      body.appendChild(sec);
      for (const i of ifaces) {
        const eids = Array.isArray(i.endpoint_ids) ? i.endpoint_ids : parseInterfaces(i.endpoint_ids);
        const row = el("div", "sink-row");
        row.innerHTML = '<div class="sink-head"><span class="sink-key">' + esc(i.function_tag||"-") + '</span>' +
          (i.module_tag ? '<span class="tag-chip lang">' + esc(i.module_tag) + '</span>' : '') +
          '<span class="skill-meta">' + eids.length + ' \u4e2a\u63a5\u53e3</span></div>' +
          (i.description ? '<div class="sink-conclusion">' + esc(i.description) + '</div>' : '');
        body.appendChild(row);
      }
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelReportFindings(body) {
  body.innerHTML = skeletonList(3);
  try {
    const items = await api("/tasks/" + state.currentTaskId + "/report-findings");
    body.innerHTML = "";
    if (!items.length) { body.appendChild(el("div", "", emptyStateHtml("doc", "暂无推修清单"))); return; }
    for (const r of items) {
      const row = el("div", "agent-run");
      const pushBadge = r.push_fix_ready ? '<span class="badge completed">\u53ef\u76f4\u63a5\u63a8\u4fee</span>' : '';
      row.innerHTML = '<div class="ar-head"><span class="ar-role">[' + esc(enumLabel(REPAIR_PRIORITY_LABELS, r.repair_priority, r.repair_priority||"-")) + '] ' + esc(r.vuln_type||"-") + '</span>' +
        '<span class="badge ' + (r.business_risk_level === "high" || r.business_risk_level === "critical" ? "failed" : r.business_risk_level === "medium" ? "pending" : "completed") + '">' +
        esc(enumLabel(BUSINESS_RISK_LABELS, r.business_risk_level, r.business_risk_level||"-")) + ' (' + esc(String(r.business_risk_score??"-")) + ')</span>' + pushBadge + '</div>' +
        '<div class="ar-meta"><span>' + esc(r.endpoint_id||"-") + '</span><span>' + timeShort(r.created_at) + '</span></div>' +
        (r.push_fix_reason ? '<div class="fi-desc">' + (r.push_fix_ready ? "\u63a8\u4fee\u7406\u7531" : "\u4e0d\u53ef\u63a8\u4fee") + ': ' + esc(r.push_fix_reason) + '</div>' : '') +
        (r.business_impact_summary ? '<div class="fi-desc">' + esc(r.business_impact_summary) + '</div>' : '') +
        (r.affected_business_scope ? '<div class="fi-desc" style="color:var(--muted)">\u5f71\u54cd\u8303\u56f4: ' + esc(r.affected_business_scope) + '</div>' : '') +
        (r.recommended_fix ? '<div class="fi-desc" style="margin-top:4px">\u4fee\u590d\u5efa\u8bae: ' + esc(r.recommended_fix) + '</div>' : '');
      body.appendChild(row);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelDisputes(body) {
  body.innerHTML = skeletonList(3);
  try {
    const items = await api("/tasks/" + state.currentTaskId + "/disputes");
    body.innerHTML = "";
    if (!items.length) { body.appendChild(el("div", "", emptyStateHtml("doc", "暂无争议记录"))); return; }
    for (const d of items) {
      const st = d.status || "";
      const badgeCls = st === "resolved" ? "completed" : (st === "open" || st === "resolving") ? "pending" : st === "manual_review" ? "failed" : "pending";
      const shortId = (d.dispute_id || "").slice(0, 8);
      const row = el("div", "sink-row");
      row.innerHTML = '<div class="sink-head"><span class="sink-key">' + esc(shortId) + '</span><span class="badge pending">' + esc(enumLabel(TARGET_TYPE_LABELS, d.target_type, d.target_type||"-")) + '</span><span class="badge ' + badgeCls + '">' + esc(enumLabel(DISPUTE_STATUS_LABELS, st, st||"-")) + '</span></div>' +
        '<div class="sink-name">' + esc(d.conflict_type||"-") + ' \u00b7 ' + esc(d.required_action||"-") + '</div>' +
        '<div class="ar-meta"><span>' + esc(d.endpoint_id||"-") + '</span><span>\u91cd\u8bd5 ' + esc(String(d.retry_count??0)) + '</span><span>' + timeShort(d.created_at) + '</span></div>' +
        (d.final_resolution ? '<div class="sink-conclusion">' + esc(d.final_resolution) + '</div>' : '');
      body.appendChild(row);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelEndpointTasks(body) {
  body.innerHTML = skeletonList(3);
  try {
    const items = await api("/tasks/" + state.currentTaskId + "/endpoint-tasks");
    body.innerHTML = "";
    if (!items.length) { body.appendChild(el("div", "", emptyStateHtml("list", "暂无审计队列"))); return; }
    const ok = items.filter(t => t.status === "success").length;
    const fail = items.filter(t => t.status === "failed").length;
    const summary = el("div", "skill-meta");
    summary.style.cssText = "margin-bottom:10px;font-size:12px";
    summary.textContent = "\u6210\u529f " + ok + " / \u5931\u8d25 " + fail + " / \u603b " + items.length;
    body.appendChild(summary);
    for (const t of items) {
      const st = t.status || "";
      const badgeCls = st === "success" ? "completed" : st === "failed" ? "failed" : "pending";
      const row = el("div", "agent-run");
      row.innerHTML = '<div class="ar-head"><span class="ar-role">' + esc(t.endpoint_id||"-") + '</span>' + runStatusBadge(st) + '</div>' +
        '<div class="ar-meta"><span>\u5c1d\u8bd5 ' + esc(String(t.attempts??0)) + '</span>' +
        (t.started_at ? '<span>' + timeShort(t.started_at) + '</span>' : '') +
        (t.finished_at ? '<span>\u2192 ' + timeShort(t.finished_at) + '</span>' : '') + '</div>' +
        (t.error ? '<div class="fi-desc" style="color:var(--red)">' + esc(t.error) + '</div>' : '');
      body.appendChild(row);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function renderPanelFindings(body) {
  body.innerHTML = skeletonList(3);
  try {
    try {
      state.findings = await api("/tasks/" + state.currentTaskId + "/findings");
      if (!state.endpoints.length) state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints");
    } catch {}
    body.innerHTML = "";
    if (!state.findings.length) { body.appendChild(el("div", "", emptyStateHtml("check", "暂无漏洞发现", "审计完成后将在此展示"))); return; }

    // Severity filter tabs
    const tabs = el("div", "config-tabbar"); tabs.style.cssText = "padding:0 0 10px;border:none;flex-wrap:wrap";
    const sevFilters = SEV_FILTER_TABS;
    let activeSev = state._findingSev || "all";
    for (const [key, label] of sevFilters) {
      const count = key === "all" ? state.findings.length : state.findings.filter(f => displaySeverity(f) === key).length;
      const b = el("button", "config-tab" + (activeSev===key?" active":""), label + " (" + count + ")");
      b.onclick = () => { state._findingSev = key; renderPanelFindings(body); };
      tabs.appendChild(b);
    }
    body.appendChild(tabs);

    let list = state.findings;
    if (activeSev !== "all") list = list.filter(f => displaySeverity(f) === activeSev);

    const flist = el("div", "f-list");
    body.appendChild(flist);
    renderEndpointFindingGroups(flist, list, state.endpoints);
  } catch (e) { body.innerHTML = '<div class="error-box">'+esc(e.message)+'</div>'; }
}

async function renderPanelEndpoints(body) {
  body.innerHTML = skeletonList(3);
  try {
    if (!state.endpoints.length) state.endpoints = await api("/tasks/" + state.currentTaskId + "/endpoints");
    body.innerHTML = "";
    if (!state.endpoints.length) { body.appendChild(el("div", "", emptyStateHtml("list", "暂无接口数据", "资产测绘完成后生成"))); return; }
    const authCounts = { auth: 0, unauth: 0 };
    let bypassCount = 0;
    for (const ep of state.endpoints) {
      const s = normAuthStatus(ep.auth_status);
      authCounts[s] = (authCounts[s] || 0) + 1;
      if (ep.auth_bypass_risk) bypassCount++;
    }
    const summary = el("div", "ov-stat-grid");
    summary.style.marginBottom = "12px";
    summary.innerHTML = '<div class="ov-stat"><div class="val">' + state.endpoints.length + '</div><div class="lbl">\u603b\u63a5\u53e3</div></div>' +
      '<div class="ov-stat"><div class="val" style="color:var(--red)">' + (authCounts.auth||0) + '</div><div class="lbl">\u9274\u6743</div></div>' +
      '<div class="ov-stat"><div class="val" style="color:var(--green)">' + (authCounts.unauth||0) + '</div><div class="lbl">\u672a\u9274\u6743</div></div>' +
      '<div class="ov-stat"><div class="val" style="color:var(--amber)">' + bypassCount + '</div><div class="lbl">\u7ed5\u8fc7\u98ce\u9669</div></div>';
    body.appendChild(summary);
    const table = el("table", "data-table");
    table.innerHTML = '<thead><tr><th>\u65b9\u6cd5</th><th>\u8def\u5f84</th><th>\u4e1a\u52a1\u63cf\u8ff0</th><th>\u63a7\u5236\u5668</th><th>\u9274\u6743</th><th>\u9274\u6743\u65b9\u5f0f</th><th>\u4f4d\u7f6e</th></tr></thead>';
    const tb = el("tbody");
    for (const ep of state.endpoints) {
      const method = (ep.http_method || "GET").toUpperCase();
      const loc = ep.file_path ? esc(ep.file_path) + (ep.start_line ? ":" + ep.start_line : "") : "-";
      const bizDesc = endpointBusinessText(ep, []);
      const authMethod = endpointAuthMethodText(ep);
      const tr = el("tr");
      tr.innerHTML = '<td><span class="method ' + method + '">' + esc(method) + '</span></td><td class="id-cell">' + esc(ep.path) + '</td><td class="endpoint-business-cell">' + esc(bizDesc || "-") + '</td><td>' + esc(ep.controller || "") + (ep.function_name ? "." + esc(ep.function_name) : "") + '</td><td>' + authBadge(ep.auth_status) + (ep.auth_bypass_risk ? ' <span class="tag-chip vuln">\u7ed5\u8fc7</span>' : '') + '</td><td class="endpoint-auth-method-cell">' + esc(authMethod || "-") + '</td><td style="font-family:var(--mono);font-size:11px">' + loc + '</td>';
      tb.appendChild(tr);
    }
    table.appendChild(tb);
    body.appendChild(table);
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + "</div>"; }
}

async function renderPanelReport(body) {
  body.innerHTML = skeletonList(3);
  try {
    state.report = await api("/tasks/" + state.currentTaskId + "/report");
    body.innerHTML = "";
    const dlBtn = el("button", "btn sm", "\u4e0b\u8f7d\u62a5\u544a"); dlBtn.style.marginBottom = "10px"; dlBtn.onclick = downloadReport; body.appendChild(dlBtn);
    const isJson = state.report.format === "json";
    const wrap = el("div", "report-view" + (isJson ? " json" : ""));
    if (isJson) { let p; try { p = JSON.stringify(JSON.parse(state.report.content), null, 2); } catch { p = state.report.content; } wrap.textContent = p; }
    else { wrap.innerHTML = state.report.content; }
    body.appendChild(wrap);
  } catch (e) { body.innerHTML = '<div class="empty-state"><div class="icon">\u270d</div>\u6682\u65e0\u62a5\u544a<br><span style="font-size:11px">\u4efb\u52a1\u5b8c\u6210\u540e\u81ea\u52a8\u751f\u6210</span></div>'; }
}

async function renderPanelMetrics(body) {
  body.innerHTML = skeletonList(3);
  try {
    state.metrics = await api("/tasks/" + state.currentTaskId + "/metrics");
    body.innerHTML = "";
    const u = state.metrics.llm_usage || {};
    const sec = el("div", "metrics-section");
    sec.innerHTML = "<h4>LLM \u7528\u91cf</h4><table class='metrics-table'><tr><td class='m-label'>\u8c03\u7528\u6b21\u6570</td><td class='m-val'>" + esc(u.calls || 0) + "</td></tr><tr><td class='m-label'>\u8f93\u5165\u4ee4\u724c</td><td class='m-val'>" + esc((u.input_tokens || 0).toLocaleString()) + "</td></tr><tr><td class='m-label'>\u8f93\u51fa\u4ee4\u724c</td><td class='m-val'>" + esc((u.output_tokens || 0).toLocaleString()) + "</td></tr><tr><td class='m-label'>\u8017\u65f6</td><td class='m-val'>" + esc((u.seconds || 0).toFixed(1)) + "\u79d2</td></tr></table>";
    body.appendChild(sec);

    const runs = state.metrics.agent_runs || [];
    if (runs.length) {
      const sec2 = el("div", "metrics-section");
      sec2.innerHTML = "<h4>Agent \u8fd0\u884c\u8bb0\u5f55 (" + runs.length + ")</h4>";
      body.appendChild(sec2);
      for (const r of runs) {
        const run = el("div", "agent-run");
        const dur = r.started_at && r.finished_at ? durationShort(r.started_at, r.finished_at) : "-";
        run.innerHTML = '<div class="ar-head"><span class="avatar ' + esc(r.agent_role) + '" style="width:22px;height:22px;font-size:10px">' + esc((agentLabel(r.agent_role) || "?").charAt(0)) + '</span><span class="ar-role">' + esc(agentLabel(r.agent_role)) + '</span>' + runStatusBadge(r.status) + "</div>" + '<div class="ar-meta"><span>\u8f6e\u6570: ' + esc(r.rounds) + "</span><span>\u4ee4\u724c: " + esc((r.token_usage || 0).toLocaleString()) + "</span><span>\u8017\u65f6: " + esc(dur) + "</span></div>" + (r.error_msg ? '<div style="font-size:11px;color:var(--red);margin-top:3px">' + esc(r.error_msg) + "</div>" : "");
        body.appendChild(run);
      }
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + "</div>"; }
}

async function renderPanelLLMCalls(body) {
  body.innerHTML = skeletonList(3);
  try {
    const calls = await api("/tasks/" + state.currentTaskId + "/llm-calls?limit=100");
    body.innerHTML = "";
    if (!calls.length) { body.appendChild(el("div", "empty-state", "\u6682\u65e0 LLM \u8c03\u7528\u8bb0\u5f55")); return; }
    // Summary
    const totalTokens = calls.reduce((s,c) => s+(c.input_tokens||0)+(c.output_tokens||0), 0);
    const totalMs = calls.reduce((s,c) => s+(c.elapsed_ms||0), 0);
    const errors = calls.filter(c => c.is_error).length;
    const grid = el("div", "mon-grid");
    grid.innerHTML = '<div class="mon-card"><div class="val">'+calls.length+'</div><div class="lbl">\u8c03\u7528</div></div>' +
      '<div class="mon-card"><div class="val">'+totalTokens.toLocaleString()+'</div><div class="lbl">\u4ee4\u724c\u6570</div></div>' +
      '<div class="mon-card"><div class="val">'+(totalMs/1000).toFixed(1)+'\u79d2</div><div class="lbl">\u8017\u65f6</div></div>' +
      '<div class="mon-card"><div class="val" style="color:'+(errors?'var(--red)':'var(--green)')+'">'+errors+'</div><div class="lbl">\u9519\u8bef</div></div>';
    body.appendChild(grid);

    // Call list
    for (const call of calls) {
      const card = el("div", "agent-run");
      const agentColor = call.agent_role === "main" || call.agent_role === "scheduler" ? "var(--accent)" : call.agent_role === "recon" ? "var(--green)" : call.agent_role === "audit" ? "var(--amber)" : call.agent_role === "reflection" ? "var(--purple)" : "var(--cyan)";
      card.innerHTML = '<div class="ar-head"><span class="avatar '+esc(call.agent_role === "main" ? "scheduler" : call.agent_role)+'" style="width:20px;height:20px;font-size:9px">'+esc((agentLabel(call.agent_role === "main" ? "scheduler" : call.agent_role)||"?").charAt(0))+'</span><span class="ar-role">'+esc(agentLabel(call.agent_role === "main" ? "scheduler" : call.agent_role))+'</span>'+(call.is_error?'<span class="badge failed">\u9519\u8bef</span>':'<span class="badge completed">\u6210\u529f</span>')+'</div>' +
        '<div class="ar-meta"><span>'+esc(call.model||"")+'</span><span>\u8c03\u7528\u65b9: '+esc(call.caller||"")+'</span></div>' +
        '<div class="ar-meta"><span>\u8f93\u5165: '+esc((call.input_tokens||0).toLocaleString())+'</span><span>\u8f93\u51fa: '+esc((call.output_tokens||0).toLocaleString())+'</span><span>'+esc((call.elapsed_ms/1000||0).toFixed(1))+'\u79d2</span></div>' +
        (call.error ? '<div style="font-size:10px;color:var(--red);margin-top:3px;font-family:var(--mono)">'+esc(call.error.substring(0,200))+'</div>' : "");
      body.appendChild(card);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">'+esc(e.message)+'</div>'; }
}

const _FLOW_EVT_COLORS = {
  llm_request: "var(--accent)", tool_call: "var(--amber)", tool_result: "var(--amber)",
  tool_error: "var(--red)", phase_start: "var(--green)", phase_complete: "var(--green)",
  task_start: "var(--cyan)", task_complete: "var(--cyan)", task_error: "var(--red)",
  thinking_start: "var(--purple)", thinking_end: "var(--purple)", finding_new: "var(--red)",
  llm_response: "var(--accent)",
};

function _flowEvtColor(type) { return _FLOW_EVT_COLORS[type] || "var(--text-mute)"; }

function _flowEvtDetail(evt) {
  const md = evt.metadata || {};
  const parts = [];
  if (evt.event_type === "llm_request" && md.messages) {
    for (const m of md.messages) {
      const role = m.role || "?";
      const content = (m.content || "").trim();
      if (content) parts.push('<div class="flow-msg"><span class="flow-role">' + esc(role) + '</span><pre class="flow-pre">' + esc(content) + '</pre></div>');
      if (m.tool_calls && m.tool_calls.length) {
        for (const tc of m.tool_calls) {
          parts.push('<div class="flow-msg"><span class="flow-role">tool_call</span><pre class="flow-pre">' + esc(tc.name + ": " + (tc.arguments || "")) + '</pre></div>');
        }
      }
    }
    if (md.tools_count) parts.unshift('<div class="flow-hint">\u53ef\u7528\u5de5\u5177: ' + esc(String(md.tools_count)) + " \u00b7 \u7b2c " + esc(String(md.iteration || "")) + " \u8f6e</div>");
  } else if (evt.event_type === "llm_response") {
    const content = (md.content || evt.message || "").trim();
    if (content) parts.push('<pre class="flow-pre">' + esc(content) + '</pre>');
    if (md.tool_calls && md.tool_calls.length) {
      for (const tc of md.tool_calls) {
        parts.push('<div class="flow-msg"><span class="flow-role">tool_call</span><pre class="flow-pre">' + esc(tc.name + ": " + (tc.arguments || "")) + '</pre></div>');
      }
    }
    if (md.is_final) parts.unshift('<div class="flow-hint">\u6700\u7ec8\u8f93\u51fa \u00b7 \u7b2c ' + esc(String(md.iteration || "")) + " \u8f6e</div>");
  } else if (evt.event_type === "tool_call" || evt.tool_name) {
    const inp = evt.tool_input || md.tool_input || md.tool_name || evt.tool_name || "";
    if (inp) parts.push('<pre class="flow-pre">' + esc(typeof inp === "string" ? inp : JSON.stringify(inp, null, 2)) + '</pre>');
  } else if (evt.event_type === "tool_result" || md.tool_output) {
    const out = evt.tool_output || md.tool_output || evt.message || "";
    if (out) parts.push('<pre class="flow-pre">' + esc(typeof out === "string" ? out : JSON.stringify(out, null, 2)) + '</pre>');
  } else if (md.content) {
    parts.push('<pre class="flow-pre">' + esc(String(md.content).substring(0, 4000)) + '</pre>');
  } else if (typeof md === "object" && Object.keys(md).length) {
    parts.push('<pre class="flow-pre">' + esc(JSON.stringify(md, null, 2).substring(0, 3000)) + '</pre>');
  }
  return parts.join("");
}

async function renderPanelAgentFlow(body) {
  body.innerHTML = skeletonList(3);
  try {
    const flow = await api("/tasks/" + state.currentTaskId + "/agent-flow?limit=500");
    body.innerHTML = "";

    // Pipeline
    const pipeSec = el("div", "flow-section");
    pipeSec.innerHTML = "<h4>\u6d41\u6c34\u7ebf\u9636\u6bb5</h4>";
    const pipe = el("div", "flow-pipeline");
    for (const step of (flow.pipeline || [])) {
      const st = step.status || "pending";
      pipe.innerHTML += '<div class="flow-step ' + esc(st) + '" title="' + esc((step.agents || []).join(", ")) + '"><div class="fs-dot"></div><div class="fs-label">' + esc(step.label) + '</div><div class="fs-node">' + esc(step.node) + '</div></div>';
    }
    pipeSec.appendChild(pipe);
    body.appendChild(pipeSec);

    // DB records
    const db = flow.db_records || {};
    const dbGrid = el("div", "mon-grid");
    dbGrid.style.marginTop = "12px";
    for (const [lbl, key] of [["\u63a5\u53e3", "endpoints"], ["\u6f0f\u6d1e", "findings"], ["\u5ba1\u6838\u7559\u75d5", "review_log"], ["\u9ed1\u677f", "blackboard_facts"], ["\u4e8b\u4ef6", "agent_events"]]) {
      dbGrid.innerHTML += '<div class="mon-card"><div class="val">' + esc(String(db[key] || 0)) + '</div><div class="lbl">' + lbl + '</div></div>';
    }
    body.appendChild(dbGrid);

    // Filter bar
    const filterBar = el("div", "flow-filter");
    filterBar.innerHTML = '<span class="flow-filter-label">\u65f6\u95f4\u7ebf\u7b5b\u9009</span>';
    const filters = [["all", "\u5168\u90e8"], ["phase", "\u9636\u6bb5"], ["llm", "LLM\u8f93\u5165"], ["tool", "\u5de5\u5177"], ["think", "\u601d\u8003"]];
    let activeFilter = "all";
    for (const [key, label] of filters) {
      const btn = el("button", "flow-fbtn" + (key === activeFilter ? " active" : ""), label);
      btn.dataset.filter = key;
      filterBar.appendChild(btn);
    }
    body.appendChild(filterBar);

    const timelineWrap = el("div", "flow-timeline-wrap");
    body.appendChild(timelineWrap);

    function matchFilter(evt, f) {
      const t = evt.event_type || "";
      if (f === "all") return true;
      if (f === "phase") return t.startsWith("phase_") || t.startsWith("task_");
      if (f === "llm") return t === "llm_request" || t === "thinking_end";
      if (f === "tool") return t.startsWith("tool_");
      if (f === "think") return t.startsWith("thinking_");
      return true;
    }

    function renderTimeline(f) {
      timelineWrap.innerHTML = "";
      const events = (flow.timeline || []).filter(e => matchFilter(e, f));
      if (!events.length) {
        timelineWrap.appendChild(el("div", "empty-state", "\u6682\u65e0\u5339\u914d\u4e8b\u4ef6"));
        return;
      }
      const tl = el("div", "timeline");
      for (const evt of events) {
        const et = evt.event_type || "";
        const color = _flowEvtColor(et);
        const detail = _flowEvtDetail(evt);
        const item = el("div", "tl-item flow-tl-item");
        item.innerHTML =
          '<div class="tl-dot" style="background:' + color + '"></div>' +
          '<div class="flow-tl-head">' +
            '<span class="flow-etype">' + esc(enumLabel(EVENT_TYPE_LABELS, et, et)) + '</span>' +
            '<span class="flow-agent">' + esc(agentLabel(resolveEventAgent(evt))) + '</span>' +
            (eventStage(evt) ? '<span class="flow-phase">' + esc(phaseLabel(eventStage(evt))) + '</span>' : (evt.phase ? '<span class="flow-phase">' + esc(phaseLabel(evt.phase)) + '</span>' : "")) +
            '<span class="flow-time">' + esc(timeShort(evt.created_at)) + '</span>' +
          '</div>' +
          (evt.message ? '<div class="flow-tl-msg">' + esc(humanizeEventMessage(evt)) + '</div>' : "") +
          (detail ? '<details class="flow-detail"><summary>\u67e5\u770b\u8f93\u5165\u5185\u5bb9</summary>' + detail + '</details>' : "");
        tl.appendChild(item);
      }
      timelineWrap.appendChild(tl);
    }

    filterBar.querySelectorAll(".flow-fbtn").forEach(btn => {
      btn.onclick = () => {
        activeFilter = btn.dataset.filter;
        filterBar.querySelectorAll(".flow-fbtn").forEach(b => b.classList.toggle("active", b.dataset.filter === activeFilter));
        renderTimeline(activeFilter);
      };
    });
    renderTimeline("all");

    // LLM jsonl logs
    if ((flow.llm_logs || []).length) {
      const logSec = el("div", "flow-section");
      logSec.innerHTML = "<h4>LLM \u8c03\u7528\u6458\u8981 (jsonl)</h4>";
      for (const rec of flow.llm_logs.slice(-20).reverse()) {
        const card = el("div", "flow-log-card");
        card.innerHTML = '<div class="flow-tl-head"><span class="flow-agent">' + esc(rec.agent_role || rec.caller || "") + '</span><span class="flow-time">' + esc(rec.timestamp || "") + '</span><span class="flow-phase">' + esc(rec.model || "") + '</span></div>' +
          (rec.req_summary ? '<div class="flow-hint">\u8bf7\u6c42: ' + esc(rec.req_summary) + '</div>' : "") +
          (rec.resp_summary ? '<div class="flow-hint">\u54cd\u5e94: ' + esc(rec.resp_summary) + '</div>' : "") +
          '<div class="flow-hint">\u4ee4\u724c ' + esc(String((rec.input_tokens||0) + (rec.output_tokens||0))) + ' \u00b7 ' + esc(String(rec.elapsed_ms||0)) + '\u6beb\u79d2</div>';
        logSec.appendChild(card);
      }
      body.appendChild(logSec);
    }
  } catch (e) { body.innerHTML = '<div class="error-box">' + esc(e.message) + '</div>'; }
}

async function downloadReport() {
  try {
    if (!state.currentTaskId) throw new Error("未选择任务");
    const res = await fetch(API + "/tasks/" + encodeURIComponent(state.currentTaskId) + "/report/download");
    if (!res.ok) {
      const text = await res.text();
      throw new Error(res.status + " " + (text || "no report"));
    }
    const blob = await res.blob();
    const filename = filenameFromDisposition(res.headers.get("content-disposition")) ||
      (state.currentTaskId + "_report.md");
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 0);
  } catch (e) { alert("\u4e0b\u8f7d\u5931\u8d25: " + e.message); }
}

function filenameFromDisposition(disposition) {
  if (!disposition) return "";
  const utf8 = disposition.match(/filename\*=UTF-8''([^;]+)/i);
  if (utf8) {
    try { return decodeURIComponent(utf8[1].trim().replace(/^"|"$/g, "")); } catch {}
  }
  const ascii = disposition.match(/filename="?([^";]+)"?/i);
  return ascii ? ascii[1].trim() : "";
}

// === Config view ===
const CONFIG_TABS = [["system","\u7cfb\u7edf\u914d\u7f6e"],["runtime","\u8fd0\u884c\u76d1\u63a7"],["llm","LLM \u6a21\u578b"],["skills","\u5ba1\u8ba1\u6280\u80fd"],["catalog","\u6f0f\u6d1e\u76ee\u5f55"],["templates","\u62a5\u544a\u6a21\u677f"],["monitor","LLM \u76d1\u63a7"]];
function renderConfig(main) {
  const topbar = el("div", "topbar");
  topbar.innerHTML = '<div class="tb-title">\u7cfb\u7edf\u914d\u7f6e</div><div class="tb-spacer"></div>';
  main.appendChild(topbar);
  const tabbar = el("div", "config-tabbar");
  for (const [key, label] of CONFIG_TABS) { const b = el("button", "config-tab" + (state.configTab === key ? " active" : ""), label); b.onclick = () => { state.configTab = key; const m = app.querySelector(".main"); if (m) { m.innerHTML = ""; renderConfig(m); } }; tabbar.appendChild(b); }
  main.appendChild(tabbar);
  const body = el("div", "config-body");
  main.appendChild(body);
  if (state.configTab === "system") renderConfigSystem(body);
  else if (state.configTab === "runtime") renderConfigRuntime(body);
  else if (state.configTab === "llm") renderConfigLLM(body);
  else if (state.configTab === "skills") renderConfigSkills(body);
  else if (state.configTab === "catalog") renderConfigCatalog(body);
  else if (state.configTab === "templates") renderConfigTemplates(body);
  else if (state.configTab === "monitor") renderConfigMonitor(body);
}

async function renderConfigSystem(c) {
  c.innerHTML = '<div class="skeleton-card">' + skeletonLines(4) + '</div>';
  let cfg; try { cfg = await api("/config"); } catch(e) { c.innerHTML = errorBoxHtml(e.message, () => renderConfigSystem(c)); return; }
  c.innerHTML = "";
  const card = el("div","cfg-card");
  card.innerHTML = "<h2>\u7cfb\u7edf\u914d\u7f6e</h2>";
  for (const [label, key] of [["\u8fd0\u884c\u73af\u5883","env"],["\u6700\u5927\u5e76\u53d1\u4efb\u52a1","max_concurrent_tasks"],["LLM\u5e76\u53d1\u6570","global_llm_concurrency"],["MCP\u5e76\u53d1\u6570","global_mcp_concurrency"],["\u5355\u4efb\u52a1\u63a5\u53e3\u5e76\u53d1","max_endpoint_concurrency_per_task"],["\u53cd\u601d\u6a21\u5f0f","enable_reflection"],["\u65e5\u5fd7\u7ea7\u522b","log_level"]]) {
    card.appendChild(el("div","cfg-row",'<span class="cfg-label">'+label+'</span><span class="cfg-value">'+esc(String(cfg[key]))+"</span>"));
  }
  card.appendChild(el("div","cfg-row",'<span class="cfg-label">\u6570\u636e\u5e93</span><span class="cfg-value" style="word-break:break-all;font-size:11px">'+esc(cfg.database_url||"")+"</span>"));
  c.appendChild(card);
}

async function renderConfigRuntime(c) {
  c.innerHTML = skeletonCards(4) + '<div class="skeleton-card">' + skeletonLines(3) + '</div>';
  let hz, metrics;
  try { hz = await api("/healthz"); } catch (e) { c.innerHTML = errorBoxHtml('healthz: ' + e.message, () => renderConfigRuntime(c)); return; }
  try { metrics = await api("/metrics"); } catch (e) { metrics = null; }
  c.innerHTML = "";
  const hCard = el("div", "cfg-card");
  let hHtml = '<h2>\u5065\u5eb7\u68c0\u67e5 <span class="badge ' + (hz.status === "ok" ? "completed" : hz.status === "degraded" ? "audit_running" : "failed") + '">' + esc(enumLabel(HEALTH_LABELS, hz.status, hz.status)) + '</span></h2>';
  hHtml += '<div class="cfg-row"><span class="cfg-label">\u6570\u636e\u5e93</span><span class="cfg-value">' + esc(enumLabel(HEALTH_LABELS, hz.checks && hz.checks.db, (hz.checks && hz.checks.db) || "-")) + '</span></div>';
  if (hz.tasks) {
    hHtml += '<div class="sev-section"><div class="ss-title">\u4efb\u52a1\u72b6\u6001\u5206\u5e03</div><div class="sev-legend">';
    for (const [k, v] of Object.entries(hz.tasks)) hHtml += '<span class="sev-leg-item"><span class="sl-n">' + v + '</span> ' + esc(STATUS_LABELS[k] || k) + '</span>';
    hHtml += '</div></div>';
  }
  hCard.innerHTML = hHtml;
  c.appendChild(hCard);
  if (!metrics) return;
  const mCard = el("div", "cfg-card");
  mCard.innerHTML = '<h2>\u5168\u5c40\u6307\u6807</h2>';
  c.appendChild(mCard);
  const grid = el("div", "mon-grid");
  grid.innerHTML = '<div class="mon-card"><div class="val">' + fmtSec(metrics.process && metrics.process.uptime_seconds) + '</div><div class="lbl">\u8fd0\u884c\u65f6\u957f</div></div>';
  if (metrics.llm && !metrics.llm.error) {
    grid.innerHTML += '<div class="mon-card"><div class="val">' + metrics.llm.calls + '</div><div class="lbl">LLM \u8c03\u7528</div></div>';
    grid.innerHTML += '<div class="mon-card"><div class="val">' + ((metrics.llm.input_tokens||0)+(metrics.llm.output_tokens||0)).toLocaleString() + '</div><div class="lbl">\u4ee4\u724c\u6570</div></div>';
    grid.innerHTML += '<div class="mon-card"><div class="val">' + (metrics.llm.error_rate * 100).toFixed(1) + '%</div><div class="lbl">\u9519\u8bef\u7387</div></div>';
  }
  if (metrics.tasks && !metrics.tasks.error) {
    grid.innerHTML += '<div class="mon-card"><div class="val">' + (metrics.tasks.running||0) + '</div><div class="lbl">\u8fd0\u884c\u4e2d</div></div>';
    grid.innerHTML += '<div class="mon-card"><div class="val">' + (metrics.tasks.stuck||0) + '</div><div class="lbl">\u5361\u4f4f</div></div>';
    grid.innerHTML += '<div class="mon-card"><div class="val">' + (metrics.tasks.retry_backlog||0) + '</div><div class="lbl">\u91cd\u8bd5\u961f\u5217</div></div>';
  }
  if (metrics.findings && metrics.findings.total) grid.innerHTML += '<div class="mon-card"><div class="val" style="color:var(--red)">' + metrics.findings.total + '</div><div class="lbl">\u6f0f\u6d1e\u603b\u6570</div></div>';
  mCard.appendChild(grid);
  if (metrics.circuit_breakers && typeof metrics.circuit_breakers === "object" && !metrics.circuit_breakers.error) {
    const cbCard = el("div", "cfg-card");
    cbCard.innerHTML = '<h2>\u7194\u65ad\u5668\u72b6\u6001</h2><table class="data-table"><thead><tr><th>\u540d\u79f0</th><th>\u72b6\u6001</th></tr></thead></table>';
    const tb = el("tbody");
    for (const [name, st] of Object.entries(metrics.circuit_breakers)) {
      tb.appendChild(el("tr", null, '<td class="id-cell">' + esc(name) + '</td><td><span class="badge ' + (st === "open" ? "failed" : st === "half_open" ? "audit_running" : "completed") + '">' + esc(enumLabel(CIRCUIT_LABELS, st, st)) + '</span></td>'));
    }
    cbCard.querySelector("table").appendChild(tb);
    c.appendChild(cbCard);
  }
}

async function renderConfigLLM(c) {
  c.innerHTML = '<div class="skeleton-card">' + skeletonLines(3) + '</div>' + '<div class="skeleton-card">' + skeletonLines(2) + '</div>';
  let data; try { data = await api("/llm/configs"); } catch(e) { c.innerHTML = errorBoxHtml(e.message, () => renderConfigLLM(c)); return; }
  c.innerHTML = "";
  const card = el("div","cfg-card");
  card.innerHTML = "<h2>LLM \u6a21\u578b ("+data.models.length+")</h2>";
  c.appendChild(card);
  for (const m of data.models) {
    let tags = "";
    if (m.is_active) tags += '<span class="badge completed">\u5f53\u524d</span>';
    if (!m.is_valid) tags += '<span class="badge failed">\u65e0\u6548</span>';
    else if (m.is_placeholder) tags += '<span class="badge pending">\u5360\u4f4d\u7b26</span>';
    if (!m.enabled) tags += '<span class="badge cancelled">\u7981\u7528</span>';
    if (m.thinking_mode) tags += '<span class="badge" style="background:var(--purple-bg);color:var(--purple)">\u601d\u8003</span>';
    const row = el("div","llm-row"+(m.is_active?" active":""));
    row.innerHTML = '<div class="llm-head"><span class="llm-name">'+esc(m.name||m.key)+"</span>"+tags+'<div class="llm-actions">'+(m.is_active?"":'<button class="link-btn" data-act="activate" data-key="'+esc(m.key)+'">\u8bbe\u4e3a\u5f53\u524d</button>')+'<button class="link-btn" data-act="edit" data-key="'+esc(m.key)+'">\u7f16\u8f91</button>'+(m.is_active?"":'<button class="link-btn danger" data-act="delete" data-key="'+esc(m.key)+'">\u5220\u9664</button>')+"</div></div>" + '<div class="llm-meta"><span>'+esc(m.provider)+"</span><span>"+esc(m.model)+"</span><span>"+esc(m.api_key_masked)+"</span></div>" + (m.base_url?'<div class="llm-meta"><span>'+esc(m.base_url)+"</span></div>":"");
    card.appendChild(row);
  }
  const addBtn = el("button","btn","+ \u65b0\u589e\u6a21\u578b"); addBtn.style.marginTop = "10px"; addBtn.onclick = () => showLLMEditModal(c,null); card.appendChild(addBtn);
  card.querySelectorAll("[data-act]").forEach(btn => { btn.onclick = async () => { const act=btn.dataset.act,key=btn.dataset.key; if(act==="activate"){try{await api("/llm/configs/"+encodeURIComponent(key)+"/activate",{method:"POST"});renderApp();}catch(e){alert(e.message);}} else if(act==="delete"){if(!confirm("\u5220\u9664 "+key+"?"))return;try{await api("/llm/configs/"+encodeURIComponent(key),{method:"DELETE"});renderApp();}catch(e){alert(e.message);}} else if(act==="edit") showLLMEditModal(c, data.models.find(m=>m.key===key)); }; });
}

function showLLMEditModal(c, model) {
  const ov = el("div","modal-ov"); const modal = el("div","modal"); const isEdit = !!model;
  modal.innerHTML = '<h3>'+(isEdit?"\u7f16\u8f91\u6a21\u578b":"\u65b0\u589e\u6a21\u578b")+'</h3><div class="form-row"><label>\u6a21\u578b\u952e\u540d (key)</label><input id="lm-key" placeholder="model_2" '+(isEdit?'value="'+esc(model.key)+'" readonly':"")+'></div><div class="form-grid"><div class="form-row"><label>\u63d0\u4f9b\u5546</label><select id="lm-provider"><option value="openai"'+(model&&model.provider==="openai"?" selected":"")+'>OpenAI \u517c\u5bb9</option><option value="anthropic"'+(model&&model.provider==="anthropic"?" selected":"")+'>Anthropic</option></select></div><div class="form-row"><label>\u6a21\u578b\u540d</label><input id="lm-model" placeholder="DeepSeek-V4-Flash" value="'+(model?esc(model.model):"")+'"></div></div><div class="form-row"><label>Base URL</label><input id="lm-baseurl" placeholder="https://api.openai.com/v1" value="'+(model?esc(model.base_url):"")+'"></div><div class="form-row"><label>API Key'+(isEdit?" (\u7559\u7a7a\u4fdd\u6301\u4e0d\u53d8)":"")+'</label><input id="lm-apikey" type="password" placeholder="sk-..."></div><div class="form-row"><label>\u5c55\u793a\u540d</label><input id="lm-name" placeholder="\u6df1\u5ea6\u641c\u7d22 V4" value="'+(model?esc(model.name):"")+'"></div><div class="form-row"><label><span class="toggle-sw"><input type="checkbox" id="lm-thinking" '+(model&&model.thinking_mode?"checked":"")+'><span class="toggle-sl"></span></span> \u601d\u8003\u6a21\u5f0f</label> <label><span class="toggle-sw"><input type="checkbox" id="lm-enabled" '+(!model||model.enabled?"checked":"")+'><span class="toggle-sl"></span></span> \u542f\u7528</label></div><div class="form-actions"><button class="btn" id="lm-save">'+(isEdit?"\u4fdd\u5b58":"\u521b\u5efa")+'</button><button class="btn ghost" id="lm-cancel">\u53d6\u6d88</button></div><div id="lm-error"></div>';
  ov.appendChild(modal); c.appendChild(ov);
  modal.querySelector("#lm-cancel").onclick = () => ov.remove();
  ov.onclick = (e) => { if(e.target===ov) ov.remove(); };
  modal.querySelector("#lm-save").onclick = async () => { const eb=modal.querySelector("#lm-error"); eb.innerHTML=""; const key=modal.querySelector("#lm-key").value.trim(); if(!key){eb.innerHTML='<div class="error-box">\u8bf7\u586b\u5199\u952e\u540d</div>';return;} const body={key,provider:modal.querySelector("#lm-provider").value,model:modal.querySelector("#lm-model").value.trim(),base_url:modal.querySelector("#lm-baseurl").value.trim(),api_key:modal.querySelector("#lm-apikey").value,name:modal.querySelector("#lm-name").value.trim(),thinking_mode:modal.querySelector("#lm-thinking").checked,enabled:modal.querySelector("#lm-enabled").checked}; if(!body.model){eb.innerHTML='<div class="error-box">\u8bf7\u586b\u5199\u6a21\u578b\u540d</div>';return;} try{await api("/llm/configs",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});ov.remove();renderApp();}catch(e){eb.innerHTML='<div class="error-box">'+esc(e.message)+"</div>";} };
}

async function renderConfigSkills(c) {
  c.innerHTML = '<div class="skeleton-card">' + skeletonLines(4) + '</div>';
  let skills, sw;
  try { skills = await api("/skills/list/detail"); sw = await api("/skills/switch"); }
  catch(e) { c.innerHTML = errorBoxHtml(e.message, () => renderConfigSkills(c)); return; }
  c.innerHTML=""; const card=el("div","cfg-card");
  const on = !!(sw && sw.skills_enabled);
  card.innerHTML='<h2>\u5ba1\u8ba1\u6280\u80fd <label class="toggle-sw" style="margin-left:8px"><input type="checkbox" id="sk-global" '+(on?"checked":"")+'><span class="toggle-sl"></span></label><span class="skill-meta" id="sk-global-lbl">'+(on?"\u5df2\u542f\u7528":"\u9ed8\u8ba4\u5173\u95ed")+'</span><button class="btn ghost sm" id="rs-btn" style="margin-left:auto">\u91cd\u8f7d</button></h2>';
  c.appendChild(card);
  card.appendChild(el("div","skill-desc","\u6280\u80fd\u9ed8\u8ba4\u5173\u95ed\uff1a\u5148\u5f00\u603b\u5f00\u5173\uff0c\u518d\u9010\u4e2a\u542f\u7528\u3002\u5173\u95ed\u65f6\u5ba1\u8ba1\u4e0d\u6ce8\u5165\u4efb\u4f55\u6280\u80fd\u3002"));
  if(!skills.length){card.appendChild(el("div","empty-sm","\u6682\u65e0\u6280\u80fd"));}
  for(const s of skills){ const row=el("div","skill-row"+(s.enabled?"":" disabled")); let tags=""; if(s.vuln_types&&s.vuln_types.length)tags+=s.vuln_types.map(t=>'<span class="tag-chip vuln">'+esc(t)+"</span>").join(""); if(s.languages&&s.languages.length)tags+=s.languages.map(l=>'<span class="tag-chip lang">'+esc(l)+"</span>").join(""); if(s.authority)tags+='<span class="tag-chip '+esc(s.authority)+'">'+esc(s.authority)+"</span>";
    row.innerHTML='<div class="skill-head"><span class="skill-name">'+esc(s.name)+"</span>"+'<label class="toggle-sw" title="\u542f\u7528\u8be5\u6280\u80fd"><input type="checkbox" class="sk-one" data-name="'+esc(s.name)+'" '+(s.enabled?"checked":"")+(on?"":" disabled")+'><span class="toggle-sl"></span></label>'+'<span class="skill-meta">P'+esc(s.priority)+"</span>"+'<div class="skill-actions"><button class="link-btn" data-detail="'+esc(s.name)+'">\u67e5\u770b\u8be6\u60c5</button></div></div>'+'<div class="skill-desc">'+esc(s.description)+"</div>"+'<div class="skill-tags">'+tags+"</div>"+'<div class="skill-meta">'+esc(s.body_size)+" \u5b57\u8282</div>"; card.appendChild(row); }
  card.querySelector("#sk-global").onchange=async(e)=>{try{await api("/skills/switch",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled:e.target.checked})});renderApp();}catch(err){alert(err.message);e.target.checked=!e.target.checked;}};
  card.querySelector("#rs-btn").onclick=async()=>{const b=card.querySelector("#rs-btn");b.textContent="\u91cd\u8f7d\u4e2d...";b.disabled=true;try{await api("/skills/reload",{method:"POST"});renderApp();}catch(e){b.textContent="\u91cd\u8f7d";b.disabled=false;alert(e.message);}};
  card.querySelectorAll(".sk-one").forEach(t=>{t.onchange=async()=>{const rw=t.closest(".skill-row");if(rw)rw.classList.toggle("disabled",!t.checked);try{await api("/skills/"+encodeURIComponent(t.dataset.name)+"/switch",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled:t.checked})});}catch(e){alert("\u66f4\u65b0\u5931\u8d25: "+e.message);t.checked=!t.checked;if(rw)rw.classList.toggle("disabled",!t.checked);}};});
  card.querySelectorAll("[data-detail]").forEach(b=>{b.onclick=()=>showSkillModal(c,b.dataset.detail);});
}
async function showSkillModal(c,name){const ov=el("div","modal-ov");ov.appendChild(el("div","modal",'<div class="loading">\u52a0\u8f7d\u4e2d...</div>'));c.appendChild(ov);ov.onclick=(e)=>{if(e.target===ov)ov.remove();};try{const s=await api("/skills/"+encodeURIComponent(name));const m=ov.querySelector(".modal");let tags="";if(s.vuln_types&&s.vuln_types.length)tags+=s.vuln_types.map(t=>'<span class="tag-chip vuln">'+esc(t)+"</span>").join("");if(s.languages&&s.languages.length)tags+=s.languages.map(l=>'<span class="tag-chip lang">'+esc(l)+"</span>").join("");m.innerHTML='<h3>'+esc(s.name)+'</h3><div class="skill-desc">'+esc(s.description)+'</div><div class="skill-tags" style="margin:8px 0">'+tags+'</div><div class="skill-meta" style="margin-bottom:12px">P'+esc(s.priority)+(s.authority?" \u00b7 "+esc(s.authority):"")+'</div><div class="skill-body">'+esc(s.body)+'</div><div class="form-actions"><button class="btn ghost" id="sk-close">\u5173\u95ed</button></div>';m.querySelector("#sk-close").onclick=()=>ov.remove();}catch(e){ov.querySelector(".modal").innerHTML='<div class="error-box">'+esc(e.message)+"</div>";}}

async function renderConfigCatalog(c) {
  c.innerHTML = '<div class="skeleton-card">' + skeletonLines(4) + '</div>';
  let data;
  try { data = await api("/vuln-catalog"); } catch (e) { c.innerHTML = errorBoxHtml(e.message, () => renderConfigCatalog(c)); return; }
  c.innerHTML = "";
  const card = el("div", "cfg-card");
  card.innerHTML = '<h2>\u6f0f\u6d1e\u76ee\u5f55 (' + data.count + ' \u7c7b)</h2>' +
    '<p class="skill-desc" style="margin:0 0 12px">\u76ee\u5f55\u4ec5\u5b9a\u4e49\u6f0f\u6d1e\u7c7b\u578b\u4e0e\u68c0\u6d4b\u8981\u70b9\uff1b\u7b49\u7ea7\u7531 LLM \u7ed3\u5408\u63a5\u53e3\u4e0a\u4e0b\u6587\u72ec\u7acb\u5224\u5b9a\u3002</p>';
  c.appendChild(card);

  // Toolbar: reload + add
  const toolbar = el("div", "skill-actions");
  toolbar.style.cssText = "margin-bottom:12px;gap:8px";
  const reloadBtn = el("button", "btn ghost sm", "\u91cd\u8f7d");
  const addBtn = el("button", "btn sm", "+ \u65b0\u589e\u6f0f\u6d1e\u7c7b\u578b");
  toolbar.appendChild(reloadBtn);
  toolbar.appendChild(addBtn);
  card.appendChild(toolbar);

  reloadBtn.onclick = async () => {
    reloadBtn.textContent = "\u91cd\u8f7d\u4e2d..."; reloadBtn.disabled = true;
    try { await api("/catalog/reload", { method: "POST" }); renderApp(); } catch (e) { reloadBtn.textContent = "\u91cd\u8f7d"; reloadBtn.disabled = false; alert(e.message); }
  };
  addBtn.onclick = () => showCatalogAddModal(c);

  // Entry list
  for (const e of data.entries) {
    const row = el("div", "cat-row");
    let hints = "";
    if (e.check_hints && e.check_hints.length) hints = e.check_hints.map(h => '<div class="fc-ev-line">\u2022 ' + esc(h) + "</div>").join("");
    row.innerHTML = '<div class="cat-head"><span class="cat-id">' + esc(e.id) + "</span>" +
      (e.category ? '<span class="tag-chip lang">' + esc(e.category) + "</span>" : "") +
      (e.maturity === "experimental" ? '<span class="tag-chip reference">\u8bd5\u9a8c\u6027</span>' : "") +
      '<span style="font-size:13px;color:var(--text-dim)">' + esc(e.name) + "</span>" +
      '<div class="skill-actions"><button class="link-btn danger cat-del" data-id="' + esc(e.id) + '">\u5220\u9664</button></div></div>' +
      '<div class="skill-desc">' + esc(e.description) + "</div>" +
      (hints ? '<div style="background:var(--bg);border-radius:5px;padding:6px 8px;margin-top:4px;font-family:var(--mono);font-size:10px;color:var(--text-dim)">' + hints + "</div>" : "");
    card.appendChild(row);
  }

  // Hook up delete buttons
  card.querySelectorAll(".cat-del").forEach(btn => {
    btn.onclick = async () => {
      const eid = btn.dataset.id;
      if (!confirm("\u5220\u9664\u6f0f\u6d1e\u7c7b\u578b \"" + eid + "\"?\n\u5df2\u5b58\u5728\u7684\u5ba1\u8ba1\u4efb\u52a1\u4e0d\u53d7\u5f71\u54cd\uff0c\u4f46\u65b0\u4efb\u52a1\u5c06\u4e0d\u518d\u652f\u6301\u6b64\u7c7b\u578b\u3002")) return;
      try {
        await api("/vuln-catalog/" + encodeURIComponent(eid), { method: "DELETE" });
        renderApp();
      } catch (e) { alert("\u5220\u9664\u5931\u8d25: " + e.message); }
    };
  });
}

function showCatalogAddModal(c) {
  const ov = el("div", "modal-ov");
  const modal = el("div", "modal");
  const cats = ["auth_access", "business_logic", "file", "injection", "output_frontend", "sensitive_data", "ssrf"];
  modal.innerHTML = '<h3>\u65b0\u589e\u6f0f\u6d1e\u7c7b\u578b</h3>' +
    '<div class="form-row"><label>ID (\u552f\u4e00\u6807\u8bc6\u7b26)</label><input id="cat-id" placeholder="custom_vuln"></div>' +
    '<div class="form-row"><label>\u540d\u79f0</label><input id="cat-name" placeholder="\u81ea\u5b9a\u4e49\u6f0f\u6d1e"></div>' +
    '<div class="form-row"><label>\u5206\u7c7b</label><select id="cat-category">' + cats.map(v => '<option value="' + v + '">' + v + "</option>").join("") + '</select></div>' +
    '<div class="form-row"><label>\u6210\u719f\u5ea6</label><select id="cat-maturity"><option value="stable">stable</option><option value="experimental">experimental</option></select></div>' +
    '<div class="form-row"><label>\u63cf\u8ff0</label><textarea id="cat-desc" placeholder="\u6f0f\u6d1e\u63cf\u8ff0..."></textarea></div>' +
    '<div class="form-row"><label>\u68c0\u67e5\u63d0\u793a (\u6bcf\u884c\u4e00\u6761)</label><textarea id="cat-hints" placeholder="\u68c0\u67e5 id \u662f\u5426\u53ef\u731c\n\u68c0\u67e5\u6743\u9650\u6821\u9a8c\n\u68c0\u67e5 owner \u5b57\u6bb5"></textarea></div>' +
    '<div class="form-actions"><button class="btn" id="cat-save">\u521b\u5efa</button><button class="btn ghost" id="cat-cancel">\u53d6\u6d88</button></div>' +
    '<div id="cat-error"></div>';
  ov.appendChild(modal);
  c.appendChild(ov);
  ov.onclick = (e) => { if (e.target === ov) ov.remove(); };
  modal.querySelector("#cat-cancel").onclick = () => ov.remove();
  modal.querySelector("#cat-save").onclick = async () => {
    const eb = modal.querySelector("#cat-error");
    eb.innerHTML = "";
    const id = modal.querySelector("#cat-id").value.trim();
    if (!id) { eb.innerHTML = '<div class="error-box">\u8bf7\u586b\u5199 ID</div>'; return; }
    const hints = modal.querySelector("#cat-hints").value.split("\n").map(s => s.trim()).filter(Boolean);
    const body = {
      id: id,
      name: modal.querySelector("#cat-name").value.trim() || id,
      category: modal.querySelector("#cat-category").value,
      maturity: modal.querySelector("#cat-maturity").value,
      description: modal.querySelector("#cat-desc").value.trim(),
      check_hints: hints,
    };
    try {
      await api("/vuln-catalog", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      ov.remove();
      renderApp();
    } catch (e) { eb.innerHTML = '<div class="error-box">' + esc(e.message) + "</div>"; }
  };
}

async function renderConfigTemplates(c){c.innerHTML='<div class="skeleton-card">'+skeletonLines(3)+'</div>';let tpls;try{tpls=await api("/templates");}catch(e){c.innerHTML=errorBoxHtml(e.message,()=>renderConfigTemplates(c));return;}c.innerHTML="";const card=el("div","cfg-card");card.innerHTML="<h2>\u62a5\u544a\u6a21\u677f ("+tpls.length+")</h2>";c.appendChild(card);for(const t of tpls){const row=el("div","tpl-row");row.innerHTML='<div class="tpl-head"><span class="skill-name">'+esc(t.name||t.template_key)+"</span>"+(t.is_default?'<span class="badge completed">\u9ed8\u8ba4</span>':"")+(t.enabled?"":'<span class="badge cancelled">\u7981\u7528</span>')+'<span class="tag-chip lang">'+esc(t.format||"")+'</span><div class="skill-actions"><button class="link-btn" data-act="view" data-id="'+t.id+'">\u67e5\u770b</button>'+(t.is_default?"":'<button class="link-btn" data-act="edit" data-id="'+t.id+'">\u7f16\u8f91</button>')+(t.is_default?"":'<button class="link-btn danger" data-act="delete" data-id="'+t.id+'">\u5220\u9664</button>')+"</div></div>"+'<div class="skill-meta">key: '+esc(t.template_key)+"</div>";card.appendChild(row);}const addBtn=el("button","btn","+ \u65b0\u589e\u6a21\u677f");addBtn.style.marginTop="10px";addBtn.onclick=()=>showTplEditModal(c,null);card.appendChild(addBtn);card.querySelectorAll("[data-act]").forEach(b=>{b.onclick=async()=>{const act=b.dataset.act,id=parseInt(b.dataset.id);if(act==="view")showTplDetailModal(c,id);else if(act==="edit")showTplEditModal(c,id);else if(act==="delete"){if(!confirm("\u5220\u9664\u6a21\u677f?"))return;try{await api("/templates/"+id,{method:"DELETE"});renderApp();}catch(e){alert(e.message);}}};});}
async function showTplDetailModal(c,id){const ov=el("div","modal-ov");ov.appendChild(el("div","modal",'<div class="loading">\u52a0\u8f7d\u4e2d...</div>'));c.appendChild(ov);ov.onclick=(e)=>{if(e.target===ov)ov.remove();};try{const t=await api("/templates/"+id);const m=ov.querySelector(".modal");m.innerHTML='<h3>'+esc(t.name)+'</h3><div class="skill-meta" style="margin-bottom:12px">key: '+esc(t.template_key)+" \u00b7 "+esc(t.format)+'</div><div class="tpl-body">'+esc(t.body)+'</div><div class="form-actions"><button class="btn ghost" id="tp-close">\u5173\u95ed</button></div>';m.querySelector("#tp-close").onclick=()=>ov.remove();}catch(e){ov.querySelector(".modal").innerHTML='<div class="error-box">'+esc(e.message)+"</div>";}}
async function showTplEditModal(c,id){const ov=el("div","modal-ov");const modal=el("div","modal");const isEdit=id!==null;if(isEdit){modal.innerHTML='<div class="loading">\u52a0\u8f7d\u4e2d...</div>';ov.appendChild(modal);c.appendChild(ov);try{const t=await api("/templates/"+id);modal.innerHTML='<h3>\u7f16\u8f91\u6a21\u677f</h3><div class="form-row"><label>\u540d\u79f0</label><input id="tp-name" value="'+esc(t.name)+'"></div><div class="form-row"><label>\u6a21\u677f\u5185\u5bb9 (Jinja2)</label><textarea id="tp-body" style="min-height:280px">'+esc(t.body)+'</textarea></div><div class="form-row"><label><span class="toggle-sw"><input type="checkbox" id="tp-enabled" '+(t.enabled?"checked":"")+'><span class="toggle-sl"></span></span> \u542f\u7528</label></div><div class="form-actions"><button class="btn" id="tp-save">\u4fdd\u5b58</button><button class="btn ghost" id="tp-cancel">\u53d6\u6d88</button></div><div id="tp-error"></div>';}catch(e){modal.innerHTML='<div class="error-box">'+esc(e.message)+"</div>";return;}}else{modal.innerHTML='<h3>\u65b0\u589e\u6a21\u677f</h3><div class="form-row"><label>\u6a21\u677f\u952e\u540d (key)</label><input id="tp-key" placeholder="custom_report"></div><div class="form-row"><label>\u540d\u79f0</label><input id="tp-name" placeholder="\u81ea\u5b9a\u4e49\u62a5\u544a"></div><div class="form-row"><label>\u683c\u5f0f</label><select id="tp-format"><option value="markdown">Markdown</option><option value="json">JSON</option></select></div><div class="form-row"><label>\u6a21\u677f\u5185\u5bb9 (Jinja2)</label><textarea id="tp-body" style="min-height:280px" placeholder="{# Jinja2 template #}\n# {{ task.id }} ..."></textarea></div><div class="form-actions"><button class="btn" id="tp-save">\u521b\u5efa</button><button class="btn ghost" id="tp-cancel">\u53d6\u6d88</button></div><div id="tp-error"></div>';ov.appendChild(modal);c.appendChild(ov);}ov.onclick=(e)=>{if(e.target===ov)ov.remove();};modal.querySelector("#tp-cancel").onclick=()=>ov.remove();modal.querySelector("#tp-save").onclick=async()=>{const eb=modal.querySelector("#tp-error");eb.innerHTML="";const name=modal.querySelector("#tp-name").value.trim();const body=modal.querySelector("#tp-body").value;if(!name){eb.innerHTML='<div class="error-box">\u8bf7\u586b\u5199\u540d\u79f0</div>';return;}try{if(isEdit){await api("/templates/"+id,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify({name,body,enabled:modal.querySelector("#tp-enabled").checked})});}else{const key=modal.querySelector("#tp-key").value.trim();if(!key){eb.innerHTML='<div class="error-box">\u8bf7\u586b\u5199\u952e\u540d</div>';return;}await api("/templates",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({template_key:key,name,format:modal.querySelector("#tp-format").value,body})});}ov.remove();renderApp();}catch(e){eb.innerHTML='<div class="error-box">'+esc(e.message)+"</div>";}};}

async function renderConfigMonitor(c){c.innerHTML=skeletonCards(4);let data;try{data=await api("/llm/monitor");}catch(e){c.innerHTML=errorBoxHtml(e.message,()=>renderConfigMonitor(c));return;}c.innerHTML="";const totalTokens=Object.values(data.by_model||{}).reduce((s,v)=>s+(v.input_tokens||0)+(v.output_tokens||0),0);const totalSec=Object.values(data.by_model||{}).reduce((s,v)=>s+(v.seconds||0),0);const grid=el("div","mon-grid");for(const[label,val]of[["\u603b\u8c03\u7528",data.total_calls],["\u603b\u4ee4\u724c\u6570",totalTokens.toLocaleString()],["\u603b\u8017\u65f6",totalSec.toFixed(1)+"\u79d2"],["\u6a21\u578b\u6570",Object.keys(data.by_model||{}).length]]){grid.appendChild(el("div","mon-card",'<div class="val">'+esc(String(val))+'</div><div class="lbl">'+esc(label)+"</div>"));}c.appendChild(grid);for(const[title,entries]of[["\u6309\u6a21\u578b\u7edf\u8ba1",data.by_model],["\u6309\u8c03\u7528\u65b9\u7edf\u8ba1",data.by_caller]]){if(entries&&Object.keys(entries).length){const card=el("div","cfg-card");card.innerHTML='<h2>'+title+'</h2><table class="data-table"><thead><tr><th>\u540d\u79f0</th><th>\u8c03\u7528</th><th>\u8f93\u5165\u4ee4\u724c</th><th>\u8f93\u51fa\u4ee4\u724c</th><th>\u8017\u65f6</th></tr></thead></table>';const tb=el("tbody");for(const[k,v]of Object.entries(entries))tb.appendChild(el("tr",null,'<td class="id-cell" data-label="\u540d\u79f0">'+esc(k)+"</td><td data-label=\"\u8c03\u7528\">"+esc(v.calls)+"</td><td data-label=\"\u8f93\u5165\u4ee4\u724c\">"+esc((v.input_tokens||0).toLocaleString())+"</td><td data-label=\"\u8f93\u51fa\u4ee4\u724c\">"+esc((v.output_tokens||0).toLocaleString())+"</td><td data-label=\"\u8017\u65f6\">"+esc((v.seconds||0).toFixed(1))+"\u79d2</td>"));card.querySelector("table").appendChild(tb);c.appendChild(card);}}if(data.total_calls===0)c.appendChild(el("div","empty-sm","\u5c1a\u65e0 LLM \u8c03\u7528\u8bb0\u5f55"));}

// Error boundary
try {
  route();
} catch(err) {
  var errApp = document.getElementById("app");
  if (errApp) errApp.innerHTML = '<div style="padding:40px;color:#f87171;font-family:monospace;font-size:14px">' +
    '<h2 style="margin-bottom:12px">JS Error</h2>' +
    '<pre style="white-space:pre-wrap;word-break:break-all">' +
    (err && err.stack ? err.stack : String(err)) +
    '</pre></div>';
  console.error("Route error:", err);
}

