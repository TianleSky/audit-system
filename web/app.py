"""Web API routes: task CRUD + SSE stream + skills/templates/config.



Section 6.7 SSE + Section 5 CRUD + Section 11 Web layer.



Design:

- Route handlers are plain async functions; FastAPI is lazy-imported (tests can run without fastapi)

- DB ops go through db.session; SSE goes through EventManager.stream

- Task creation only inserts a pending row; execution is pulled by TaskScheduler worker

- Terminal events trigger SSE disconnect

"""



from __future__ import annotations



import json

import logging

import time

import uuid

from typing import Any



from sqlalchemy import text



from core.config import get_config

from core.event_manager import EventManager, ensure_event_manager

from db.session import session_scope



log = logging.getLogger("audit.web")



from web.services.task_service import (
    cancel_task,
    create_task,
    delete_task,
    get_events_history,
    get_task,
    get_task_endpoints,
    get_task_findings,
    get_task_report,
    list_tasks,
    stream_events,
)


from web.services.api_service import (
    create_template,
    delete_llm_config,
    delete_template,
    get_config_snapshot,
    get_dashboard,
    get_healthz,
    get_llm_calls,
    get_llm_monitor_snapshot,
    get_metrics,
    get_skill_detail,
    get_skills_switch,
    get_task_agent_flow,
    get_task_blackboard,
    get_task_disputes,
    get_task_endpoint_tasks,
    get_task_metrics,
    get_task_overview,
    get_task_report_findings,
    get_task_review_log,
    get_task_security_profile,
    get_template_detail,
    list_llm_configs,
    list_skills,
    list_skills_detail,
    list_templates,
    list_vuln_catalog,
    reload_catalog,
    reload_skills,
    save_llm_config,
    set_active_llm,
    set_skill_switch,
    set_skills_switch,
    update_finding_status,
    update_template,
)


def _require_fastapi():

    try:

        from fastapi import APIRouter, FastAPI, HTTPException, Query, Request

        from fastapi.responses import Response, StreamingResponse

        from fastapi.staticfiles import StaticFiles

        from fastapi.middleware.cors import CORSMiddleware

        return dict(

            APIRouter=APIRouter, FastAPI=FastAPI, HTTPException=HTTPException,

            Query=Query, Request=Request, Response=Response, StreamingResponse=StreamingResponse,

            StaticFiles=StaticFiles, CORSMiddleware=CORSMiddleware,

        )

    except ImportError as exc:

        raise RuntimeError("FastAPI not installed. pip install fastapi uvicorn") from exc




def _row_to_dict(row) -> dict:

    mapping = row._mapping

    return {k: mapping[k] for k in mapping.keys()}





def create_app(lifespan=None):

    fapi = _require_fastapi()

    FastAPI = fapi["FastAPI"]

    APIRouter = fapi["APIRouter"]

    HTTPException = fapi["HTTPException"]

    Query = fapi["Query"]

    Request = fapi["Request"]

    StreamingResponse = fapi["StreamingResponse"]

    StaticFiles = fapi["StaticFiles"]

    CORSMiddleware = fapi["CORSMiddleware"]

    # 把 Request 注入模块全局命名空间,使路由函数注解能被 FastAPI 正确解析

    # (闭包局部变量不在函数 __globals__ 中,FastAPI 的 analyze_param 需从全局解析类型)

    import sys as _sys

    _sys.modules[__name__].Request = Request

    app = FastAPI(title="whitebox audit", version="1.0.0", lifespan=lifespan)

    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

    router = APIRouter(prefix="/api")



    from web.api.routes import register_api_routes

    register_api_routes(router, fapi, _sys.modules[__name__])

    app.include_router(router)

    import os

    static_dir = os.path.join(os.path.dirname(__file__), "static")



    # no-cache middleware for static files (dev-friendly: always fetch latest)

    from starlette.middleware.base import BaseHTTPMiddleware



    class NoCacheStaticMiddleware(BaseHTTPMiddleware):

        async def dispatch(self, request, call_next):

            response = await call_next(request)

            if request.url.path.startswith("/static") or request.url.path == "/" or request.url.path.endswith(".html"):

                response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"

                response.headers["Pragma"] = "no-cache"

                response.headers["Expires"] = "0"

            # Ensure charset=utf-8 for all text-based responses

            ct = response.headers.get("content-type", "")

            if "; charset" not in ct and any(t in ct for t in ("javascript", "text/css", "text/html", "application/json", "text/plain")):

                response.headers["content-type"] = ct + "; charset=utf-8"

            return response



    app.add_middleware(NoCacheStaticMiddleware)



    if os.path.isdir(static_dir):

        app.mount("/static", StaticFiles(directory=static_dir), name="static")

    app.mount("/", StaticFiles(directory=static_dir, html=True), name="root")

    return app





try:

    app = create_app()

except RuntimeError:

    app = None

