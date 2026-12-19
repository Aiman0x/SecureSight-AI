"""Shared passive helpers for transport/header checks."""
from scanner.finding_factory import make_finding, is_evaluable, is_html

def finding(check_id, page, evidence, context=None, detail=""):
    return make_finding(check_id, page.final_url, evidence, context=context or {}, detail=detail)

def valid_page(page):
    return is_evaluable(page)

def header(page, name):
    return page.headers.get(name.lower())

def is_https(page):
    return page.final_url.lower().startswith("https://")
