#!/usr/bin/env python3
"""GitNexus audit toolkit — multi-language interface extraction & Security IR."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .export_endpoint import export_endpoint, slim_for_audit
from .java.export import export_java_apis, route_slug, write_apis_csv, write_apis_json


def _default_output(
    repo_path: Path,
    *,
    mode: str,
    fmt: str,
    route: str = "",
    with_source: bool = False,
) -> Path:
    name = repo_path.name
    if mode == "list":
        suffix = "-source" if with_source else ""
        ext = "csv" if fmt == "csv" else "json"
        return Path(f"{name}-java-apis{suffix}.{ext}")
    slug = route_slug(route)
    if mode == "audit":
        return Path(f"{name}-{slug}-audit.json")
    return Path(f"{name}-{slug}-full.json")


def _run_java_list(args: argparse.Namespace, repo_path: Path) -> int:
    rows = export_java_apis(
        repo_path,
        include_data_flow=args.data_flow,
        include_source=args.source,
        route=args.route,
        function=args.function,
        method=args.method,
    )

    fmt = args.format
    output_path = (
        Path(args.output)
        if args.output
        else _default_output(repo_path, mode="list", fmt=fmt, with_source=args.source)
    )

    if fmt == "csv":
        output_path = write_apis_csv(rows, output_path, include_source=args.source)
    else:
        output_path = write_apis_json(rows, output_path)

    extras = []
    if args.data_flow:
        extras.append("data-flow")
    if args.source:
        extras.append("source")
    extra = f" [{', '.join(extras)}]" if extras else ""
    print(f"DONE -> {output_path} ({len(rows)} APIs{extra})")
    return 0


def _run_java_endpoint(args: argparse.Namespace, repo_path: Path, *, audit: bool) -> int:
    if not args.route:
        label = "--audit" if audit else "--full"
        print(f"ERROR: {label} 需要 --route 指定接口路径片段", file=sys.stderr)
        return 1

    payload = export_endpoint(
        repo_path,
        route=args.route,
        function=args.function,
        method=args.method,
        max_depth=args.max_depth,
    )
    if audit:
        payload = slim_for_audit(payload)

    output_path = (
        Path(args.output)
        if args.output
        else _default_output(repo_path, mode="audit" if audit else "full", fmt="json", route=args.route)
    )
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if audit:
        content_count = len(payload.get("content") or [])
        print(f"DONE -> {output_path} (audit IR, content_blocks={content_count})")
    else:
        symbols = len((payload.get("gitnexus") or {}).get("symbols") or {})
        edges = len((payload.get("gitnexus") or {}).get("edges") or [])
        inputs = len(payload.get("inputs") or [])
        outputs = len(payload.get("outputs") or [])
        print(
            f"DONE -> {output_path} "
            f"(full: symbols={symbols}, edges={edges}, inputs={inputs}, outputs={outputs})"
        )
    return 0


def _resolve_mode(args: argparse.Namespace) -> str:
    if args.audit:
        return "audit"
    if args.full:
        return "full"
    return "list"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="GitNexus 审计工具：从已索引仓库提取 HTTP 接口并生成 Security IR",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
导出模式（-j 下）:
  默认 / --list          批量接口清单 → CSV 或 JSON
  --full --route <片段>  单接口深度：inputs + outputs + 调用图 + 全链路源码
  --audit --route <片段> 单接口审计 IR：api + inputs + outputs + content（给 LLM / vin.py）

示例:
  python main.py -j -p /path/to/repo
  python main.py -j -p /path/to/repo --format json
  python main.py -j -p /path/to/repo --format json --source
  python main.py -j -p /path/to/repo --data-flow -o apis.csv
  python main.py -j -p /path/to/repo --full --route /flow/login
  python main.py -j -p /path/to/repo --audit --route stopProcess --method POST
        """,
    )

    parser.add_argument(
        "-p",
        "--project",
        dest="repo",
        default=os.environ.get("GITNEXUS_REPO", ""),
        help="已 GitNexus 索引的项目路径 (也可设 GITNEXUS_REPO)",
    )

    lang = parser.add_argument_group("语言 (必选其一)")
    lang.add_argument("-j", "--java", action="store_true", help="Java Spring MVC")

    mode = parser.add_argument_group("导出模式 (默认: 批量清单)")
    mode.add_argument("--list", action="store_true", help="批量接口清单 (默认)")
    mode.add_argument(
        "--full",
        action="store_true",
        help="单接口深度导出：inputs + outputs + 调用图 + 符号源码 (需 --route)",
    )
    mode.add_argument(
        "--audit",
        action="store_true",
        help="单接口审计 IR：api + inputs + outputs + content (需 --route)",
    )

    parser.add_argument("-o", "--output", default="", help="输出文件路径")
    parser.add_argument(
        "--format",
        choices=("csv", "json"),
        default="csv",
        help="批量模式输出格式 (默认: csv；--full/--audit 固定 JSON)",
    )
    parser.add_argument("--route", default="", help="URL 路径片段 (--full/--audit 必填；批量模式可选过滤)")
    parser.add_argument("--function", default="", help="Controller 方法名")
    parser.add_argument("--method", default="", help="HTTP 方法，如 GET / POST")

    enrich = parser.add_argument_group("批量模式增强")
    enrich.add_argument(
        "--data-flow",
        action="store_true",
        help="追踪每个接口的 CALLS 调用链 (较慢)",
    )
    enrich.add_argument(
        "--source",
        action="store_true",
        help="附加 Controller 方法源码切片 (JSON 或 CSV)",
    )

    parser.add_argument(
        "--max-depth",
        type=int,
        default=4,
        help="--full 调用图 BFS 深度 (默认: 4)",
    )

    args = parser.parse_args()

    if not args.repo:
        parser.error("请指定项目路径: -p /path/to/repo")
    if not args.java:
        parser.error("请指定语言: -j (Java)")

    if args.full and args.audit:
        parser.error("--full 与 --audit 不能同时使用")

    repo_path = Path(args.repo).resolve()
    if not (repo_path / ".gitnexus").exists():
        print(
            f"ERROR: 未找到 GitNexus 索引 {repo_path}/.gitnexus\n"
            f"请先在项目目录执行: gitnexus analyze",
            file=sys.stderr,
        )
        return 1

    export_mode = _resolve_mode(args)
    if export_mode == "audit":
        return _run_java_endpoint(args, repo_path, audit=True)
    if export_mode == "full":
        return _run_java_endpoint(args, repo_path, audit=False)
    return _run_java_list(args, repo_path)


if __name__ == "__main__":
    raise SystemExit(main())