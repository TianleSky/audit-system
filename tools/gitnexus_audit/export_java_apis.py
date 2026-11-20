"""Compatibility wrapper: export_java_apis -> extract_api.extract_apis"""
from .extract_api import extract_apis as export_java_apis

def export_routes(repo_path):
    return export_java_apis(repo_path)
