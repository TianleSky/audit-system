"""FastAPI route registration for the audit web API."""

from __future__ import annotations

from urllib.parse import quote


_REPORT_FORMATS = {
    "markdown": ("md", "text/markdown; charset=utf-8"),
    "md": ("md", "text/markdown; charset=utf-8"),
    "html": ("html", "text/html; charset=utf-8"),
    "json": ("json", "application/json; charset=utf-8"),
}


def _report_download_headers(task_id: str, fmt: str) -> tuple[str, str, dict]:
    ext, media_type = _REPORT_FORMATS.get(str(fmt or "").lower(), ("txt", "text/plain; charset=utf-8"))
    safe_task_id = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(task_id))
    filename = f"{safe_task_id or 'task'}_report.{ext}"
    encoded = quote(filename)
    return filename, media_type, {
        "Content-Disposition": f"attachment; filename=\"{filename}\"; filename*=UTF-8''{encoded}",
        "Cache-Control": "no-store",
    }


def register_api_routes(router, fapi: dict, handlers) -> None:
    """Attach all /api routes to ``router``.

    ``handlers`` is normally the ``web.app`` module. Keeping handlers injected
    lets this first split move route wiring without changing endpoint behavior.
    """

    HTTPException = fapi["HTTPException"]
    Query = fapi["Query"]
    Request = fapi["Request"]
    Response = fapi["Response"]
    StreamingResponse = fapi["StreamingResponse"]
    globals()["Request"] = Request

    async def _missing_handler(*args, **kwargs):
        raise RuntimeError("route handler is not defined")

    get_healthz = getattr(handlers, "get_healthz", _missing_handler)
    get_metrics = getattr(handlers, "get_metrics", _missing_handler)
    create_task = getattr(handlers, "create_task", _missing_handler)
    list_tasks = getattr(handlers, "list_tasks", _missing_handler)
    get_task = getattr(handlers, "get_task", _missing_handler)
    cancel_task = getattr(handlers, "cancel_task", _missing_handler)
    resume_task = getattr(handlers, "resume_task", _missing_handler)
    delete_task = getattr(handlers, "delete_task", _missing_handler)
    get_dashboard = getattr(handlers, "get_dashboard", _missing_handler)
    update_finding_status = getattr(handlers, "update_finding_status", _missing_handler)
    get_llm_calls = getattr(handlers, "get_llm_calls", _missing_handler)
    get_task_endpoints = getattr(handlers, "get_task_endpoints", _missing_handler)
    get_task_findings = getattr(handlers, "get_task_findings", _missing_handler)
    get_task_report = getattr(handlers, "get_task_report", _missing_handler)
    get_events_history = getattr(handlers, "get_events_history", _missing_handler)
    stream_events = getattr(handlers, "stream_events", _missing_handler)
    list_skills = getattr(handlers, "list_skills", _missing_handler)
    reload_skills = getattr(handlers, "reload_skills", _missing_handler)
    get_skills_switch = getattr(handlers, "get_skills_switch", _missing_handler)
    set_skills_switch = getattr(handlers, "set_skills_switch", _missing_handler)
    set_skill_switch = getattr(handlers, "set_skill_switch", _missing_handler)
    list_templates = getattr(handlers, "list_templates", _missing_handler)
    reload_catalog = getattr(handlers, "reload_catalog", _missing_handler)
    get_config_snapshot = getattr(handlers, "get_config_snapshot", _missing_handler)
    list_skills_detail = getattr(handlers, "list_skills_detail", _missing_handler)
    get_skill_detail = getattr(handlers, "get_skill_detail", _missing_handler)
    list_llm_configs = getattr(handlers, "list_llm_configs", _missing_handler)
    save_llm_config = getattr(handlers, "save_llm_config", _missing_handler)
    delete_llm_config = getattr(handlers, "delete_llm_config", _missing_handler)
    set_active_llm = getattr(handlers, "set_active_llm", _missing_handler)
    list_vuln_catalog = getattr(handlers, "list_vuln_catalog", _missing_handler)
    get_template_detail = getattr(handlers, "get_template_detail", _missing_handler)
    get_llm_monitor_snapshot = getattr(handlers, "get_llm_monitor_snapshot", _missing_handler)
    get_task_metrics = getattr(handlers, "get_task_metrics", _missing_handler)
    get_task_security_profile = getattr(handlers, "get_task_security_profile", _missing_handler)
    get_task_review_log = getattr(handlers, "get_task_review_log", _missing_handler)
    get_task_blackboard = getattr(handlers, "get_task_blackboard", _missing_handler)
    get_task_overview = getattr(handlers, "get_task_overview", _missing_handler)
    get_task_disputes = getattr(handlers, "get_task_disputes", _missing_handler)
    get_task_endpoint_tasks = getattr(handlers, "get_task_endpoint_tasks", _missing_handler)
    get_task_report_findings = getattr(handlers, "get_task_report_findings", _missing_handler)
    get_task_agent_flow = getattr(handlers, "get_task_agent_flow", _missing_handler)
    create_template = getattr(handlers, "create_template", _missing_handler)
    update_template = getattr(handlers, "update_template", _missing_handler)
    delete_template = getattr(handlers, "delete_template", _missing_handler)

    @router.get("/health")

    async def health():

        return {"status": "ok"}



    @router.get("/healthz")

    async def healthz():

        return await get_healthz()



    @router.get("/metrics")

    async def metrics():

        return await get_metrics()



    @router.post("/tasks")

    async def api_create_task(request: Request):

        body = await request.json()

        return await create_task(body)





    @router.get("/tasks")

    async def api_list_tasks(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):

        return await list_tasks(limit, offset)



    @router.get("/tasks/{task_id}")

    async def api_get_task(task_id: str):

        task = await get_task(task_id)

        if task is None:

            raise HTTPException(status_code=404, detail="task not found")

        return task



    @router.post("/tasks/{task_id}/cancel")

    async def api_cancel_task(task_id: str):

        ok = await cancel_task(task_id)

        if not ok:

            raise HTTPException(status_code=409, detail="task not cancellable")

        return {"id": task_id, "status": "cancelled"}



    @router.post("/tasks/{task_id}/resume")

    async def api_resume_task(task_id: str):

        ok = await resume_task(task_id)

        if not ok:

            raise HTTPException(status_code=409, detail="task not in resumable state")

        return {"id": task_id, "status": "pending", "message": "已重新入队,Worker 将从 checkpoint 续跑"}



    @router.post("/tasks/{task_id}/export-session")

    async def api_export_session(task_id: str, request: Request):

        body = {}

        try:

            body = await request.json()

        except Exception:

            pass

        checkpoint = body.get("checkpoint") or "asset_mapping"

        task = await get_task(task_id)

        if task is None:

            raise HTTPException(status_code=404, detail="task not found")

        from core.audit_session_writer import write_audit_session_md

        path = await write_audit_session_md(

            task_id, checkpoint=checkpoint, repo_path=task.get("repo_path") or "",

        )

        if path is None:

            raise HTTPException(status_code=500, detail="export failed")

        return {"path": str(path), "checkpoint": checkpoint}



    @router.delete("/tasks/{task_id}")

    async def api_delete_task(task_id: str):

        ok = await delete_task(task_id)

        if not ok:

            raise HTTPException(status_code=409, detail="task cannot be deleted (still running)")

        return {"id": task_id, "deleted": True}



    @router.get("/dashboard")

    async def api_dashboard():

        return await get_dashboard()



    @router.patch("/tasks/{task_id}/findings/{finding_id}")

    async def api_update_finding(task_id: str, finding_id: str, request: Request):

        body = await request.json()

        result = await update_finding_status(task_id, finding_id, body.get("status", "open"))

        if result is None:

            raise HTTPException(status_code=404, detail="finding not found")

        return result



    @router.get("/tasks/{task_id}/llm-calls")

    async def api_llm_calls(task_id: str, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):

        return await get_llm_calls(task_id, limit, offset)



    @router.get("/tasks/{task_id}/endpoints")

    async def api_task_endpoints(task_id: str):

        return await get_task_endpoints(task_id)



    @router.get("/tasks/{task_id}/findings")

    async def api_task_findings(task_id: str):

        return await get_task_findings(task_id)



    @router.get("/tasks/{task_id}/report")

    async def api_task_report(task_id: str):

        report = await get_task_report(task_id)

        if report is None:

            raise HTTPException(status_code=404, detail="no report")

        return report


    @router.get("/tasks/{task_id}/report/download")

    async def api_task_report_download(task_id: str):

        report = await get_task_report(task_id)

        if report is None:

            raise HTTPException(status_code=404, detail="no report")

        _, media_type, headers = _report_download_headers(task_id, report.get("format", "markdown"))

        return Response(

            content=str(report.get("content") or "").encode("utf-8"),

            media_type=media_type,

            headers=headers,

        )



    @router.get("/tasks/{task_id}/events")

    async def api_task_events(task_id: str, after_sequence: int = Query(0, ge=0),

                              include_thinking: bool = Query(True),

                              include_tool_calls: bool = Query(True)):

        return await get_events_history(task_id, after_sequence, include_thinking, include_tool_calls)



    @router.get("/tasks/{task_id}/stream")

    async def api_task_stream(task_id: str, after_sequence: int = Query(0, ge=0),

                              include_thinking: bool = Query(True),

                              include_tool_calls: bool = Query(True)):

        return StreamingResponse(

            stream_events(task_id, after_sequence, include_thinking, include_tool_calls),

            media_type="text/event-stream",

            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},

        )



    @router.get("/skills/list")

    async def api_skills_list():

        return await list_skills()



    @router.post("/skills/reload")

    async def api_skills_reload():

        return await reload_skills()



    @router.get("/skills/switch")

    async def api_skills_switch_get():

        return await get_skills_switch()



    @router.post("/skills/switch")

    async def api_skills_switch_set(request: Request):

        body = await request.json()

        return await set_skills_switch(bool(body.get("enabled", False)))



    @router.post("/skills/{skill_name}/switch")

    async def api_skill_switch_set(skill_name: str, request: Request):

        body = await request.json()

        return await set_skill_switch(skill_name, bool(body.get("enabled", False)))



    @router.get("/templates")

    async def api_templates():

        return await list_templates()



    @router.post("/catalog/reload")

    async def api_catalog_reload():

        return await reload_catalog()



    @router.get("/config")

    async def api_config():

        return await get_config_snapshot()





    @router.get("/skills/list/detail")

    async def api_skills_list_detail():

        return await list_skills_detail()



    @router.get("/skills/{skill_name}")

    async def api_skill_detail(skill_name: str):

        detail = await get_skill_detail(skill_name)

        if detail is None:

            raise HTTPException(status_code=404, detail="skill not found")

        return detail



    @router.get("/llm/configs")

    async def api_llm_configs():

        return await list_llm_configs()



    @router.post("/llm/configs")

    async def api_save_llm_config(request: Request):

        body = await request.json()

        try:

            return await save_llm_config(body)

        except ValueError as e:

            raise HTTPException(status_code=400, detail=str(e))



    @router.delete("/llm/configs/{key}")

    async def api_delete_llm_config(key: str):

        ok = await delete_llm_config(key)

        if not ok:

            raise HTTPException(status_code=404, detail="model not found")

        return {"deleted": key}



    @router.post("/llm/configs/{key}/activate")

    async def api_activate_llm(key: str):

        ok = await set_active_llm(key)

        if not ok:

            raise HTTPException(status_code=404, detail="model not found")

        return {"active_key": key}



    @router.get("/vuln-catalog")

    async def api_vuln_catalog():

        return await list_vuln_catalog()



    @router.post("/vuln-catalog")

    async def api_vuln_catalog_add(request: Request):

        from db.catalog import add_catalog_entry

        body = await request.json()

        ok, msg = add_catalog_entry(body)

        if not ok:

            raise HTTPException(status_code=400, detail=msg)

        return {"ok": True, "id": msg}



    @router.delete("/vuln-catalog/{entry_id}")

    async def api_vuln_catalog_delete(entry_id: str):

        from db.catalog import delete_catalog_entry

        ok, msg = delete_catalog_entry(entry_id)

        if not ok:

            raise HTTPException(status_code=404, detail=msg)

        return {"ok": True, "id": msg}



    @router.get("/templates/{template_id}")

    async def api_template_detail(template_id: int):

        detail = await get_template_detail(template_id)

        if detail is None:

            raise HTTPException(status_code=404, detail="template not found")

        return detail



    @router.get("/llm/monitor")

    async def api_llm_monitor():

        return await get_llm_monitor_snapshot()



    @router.get("/tasks/{task_id}/metrics")

    async def api_task_metrics(task_id: str):

        return await get_task_metrics(task_id)



    @router.get("/tasks/{task_id}/security-profile")

    async def api_task_security_profile(task_id: str):

        profile = await get_task_security_profile(task_id)

        if profile is None:

            raise HTTPException(status_code=404, detail="no security profile")

        return profile



    @router.get("/tasks/{task_id}/review-log")

    async def api_task_review_log(task_id: str, limit: int = Query(200, ge=1, le=500)):

        return await get_task_review_log(task_id, limit)



    @router.get("/tasks/{task_id}/blackboard")

    async def api_task_blackboard(task_id: str):

        return await get_task_blackboard(task_id)



    @router.get("/tasks/{task_id}/overview")

    async def api_task_overview(task_id: str):

        return await get_task_overview(task_id)



    @router.get("/tasks/{task_id}/disputes")

    async def api_task_disputes(task_id: str):

        return await get_task_disputes(task_id)



    @router.get("/tasks/{task_id}/endpoint-tasks")

    async def api_task_endpoint_tasks(task_id: str):

        return await get_task_endpoint_tasks(task_id)



    @router.get("/tasks/{task_id}/report-findings")

    async def api_task_report_findings(task_id: str):

        return await get_task_report_findings(task_id)



    @router.get("/tasks/{task_id}/agent-flow")

    async def api_task_agent_flow(task_id: str, limit: int = Query(500, ge=1, le=2000)):

        flow = await get_task_agent_flow(task_id, limit=limit)

        if flow is None:

            raise HTTPException(status_code=404, detail="task not found")

        return flow



    @router.post("/templates")

    async def api_create_template(request: Request):

        body = await request.json()

        result = await create_template(body)

        if result is None:

            raise HTTPException(status_code=400, detail="create failed")

        return result



    @router.put("/templates/{template_id}")

    async def api_update_template(template_id: int, request: Request):

        body = await request.json()

        result = await update_template(template_id, body)

        if result is None:

            raise HTTPException(status_code=404, detail="template not found")

        return result



    @router.delete("/templates/{template_id}")

    async def api_delete_template(template_id: int):

        ok = await delete_template(template_id)

        if not ok:

            raise HTTPException(status_code=404, detail="template not found or is default")

        return {"deleted": template_id}






