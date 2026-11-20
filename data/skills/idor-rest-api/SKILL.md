---
name: idor-rest-api
description: "REST API IDOR / 越权深度审计指引"
enabled: true
vuln_types: [idor]
languages: [java]
frameworks: []
priority: 8
metadata:
  authority: expert
  category: access_control
  tags: "idor,越权,rest,auth"
---

# IDOR / 越权 深度审计方法论

## Phase 1: 资源标识符识别
- 找接口中的 id 参数(@PathVariable / @RequestParam)
- 确认资源归属校验是否存在

## Phase 2: 归属校验审计
- 调 `context(callee)` 追踪到 Service/DAO
- 检查是否 where id = ? and user_id = ?(双条件)

## Phase 3: 决策树
├── 资源查询只按 id,不校验归属 -> vulnerable(IDOR)
├── 资源查询按 id + 当前用户 -> not_vuln
└── 资源查询按 id + 请求参数传 user_id -> vulnerable(可伪造)

## 最低必测自检 — 标 not_vuln 前必答
| # | 必测项 |
|---|--------|
| 1 | 资源 id 是否校验归属 |
| 2 | user_id 是否从 session 取而非请求参数 |
| 3 | 修改/删除操作是否校验资源归属 |