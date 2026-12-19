"""Server and technology information disclosure. (P3)

  INFO_SERVER_VERSION - Server header with a version number (nginx/1.18.0). 'nginx' alone is fine.
  INFO_POWERED_BY     - X-Powered-By / X-AspNet-Version / X-Generator style headers
  INFO_GENERATOR      - <meta name="generator" content="WordPress 6.4">
A version number alone does not mean the site is exploitable, so these are low / informational.
"""
import re

from bs4 import BeautifulSoup

from scanner.finding_factory import is_evaluable, is_html, make_finding

_VERSION = re.compile(r"\d+\.\d+")
_TECH_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def check(pages):
    findings = []
    for page in pages:
        if not is_evaluable(page):
            continue
        headers = {str(k).lower(): str(v) for k, v in page.headers.items()}

        server = headers.get("server", "")
        if server and _VERSION.search(server):
            findings.append(make_finding("INFO_SERVER_VERSION", page.final_url,
                                         f"Server header: {server[:200]}", detail=server))

        for name in _TECH_HEADERS:
            if name in headers:
                findings.append(make_finding("INFO_POWERED_BY", page.final_url,
                                             f"{name}: {headers[name][:200]}", detail=name))

        if page.html and is_html(page):
            meta = BeautifulSoup(page.html, "html.parser").find(
                "meta", attrs={"name": re.compile(r"^generator$", re.I)})
            content = (meta.get("content") or "").strip() if meta else ""
            if content:
                findings.append(make_finding("INFO_GENERATOR", page.final_url,
                                             f"Meta generator: {content[:200]}", detail=content))
    return findings
