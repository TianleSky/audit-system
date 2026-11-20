---
name: sqli-jdbc
description: "Java JDBC Statement 拼接 SQL 注入深度审计指引"
enabled: true
vuln_types: [sqli]
languages: [java]
frameworks: []
priority: 10
metadata:
  authority: expert
  category: injection
  tags: "sqli,sql注入,jdbc,statement"
---

# SQL 注入(JDBC)深度审计方法论

## Phase 1: 入口与污点源识别
- 识别 handler 参数(@RequestParam / @PathVariable / @RequestBody)
- 标记污点变量,追踪赋值链

## Phase 2: 污点传播到 Sink
- 调 `context(callee)` 追踪 Service -> DAO 层
- Sink 点:Statement.executeQuery / Statement.executeUpdate

## Phase 3: 审计决策树
目标有数据库交互?
├── Step 1: JDBC 直接拼接?
│   └── Statement.executeQuery("SELECT ... WHERE id=" + userId) -> vulnerable
└── Step 2: 全部用参数绑定?
    └── PreparedStatement / setString -> not_vuln

## 最低必测自检 — 标 not_vuln 前必答
| # | 必测项 | 跳过的合法理由 |
|---|--------|---------------|
| 1 | 检查所有 SQL 拼接点 | 接口无数据库交互 |
| 2 | 确认参数绑定是否覆盖所有用户输入 | — |
| 3 | 检查 ORDER BY / LIKE 场景 | — |
| 4 | 确认 sanitization 未被绕过 | 无 sanitization |