"""Same-origin breadth-first crawler (FR-2). No login, no form submit, no JS."""
from __future__ import annotations

import logging
import re
from collections import defaultdict, deque
from typing import Optional
from urllib.parse import unquote, urldefrag, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from models import CookieData, FormData, PageData, ScanConfig
from core.http_client import FetchResult, SafeHttpClient, mask_secret, tls_probe
from core.scope import is_in_scope, resolve_and_check
from core.validator import normalize_url, parse_url, validate_target

log = logging.getLogger("securesight.crawler")

HARD_MAX_PAGES = 20
HARD_MAX_DEPTH = 2
MAX_HTML_CHARS = 500_000
MAX_QUERY_VARIANTS = 3  # per path, for query-only duplicates

NON_HTML_EXT = {
    "jpg", "jpeg", "png", "gif", "svg", "webp", "ico", "bmp", "tiff", "avif",
    "pdf", "zip", "gz", "tar", "tgz", "rar", "7z", "bz2", "xz",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "rtf",
    "mp3", "mp4", "avi", "mov", "wmv", "webm", "ogg", "wav", "flac",
    "css", "js", "mjs", "json", "xml", "map", "woff", "woff2", "ttf", "eot", "otf",
    "exe", "dmg", "iso", "bin", "apk", "msi",
}
SESSION_NAME = re.compile(
    r"(sess|sid$|^sid|auth|token|jwt|login|sso|connect\.sid|phpsessid|jsessionid|aspsessionid|laravel_session)",
    re.I,
)
CSRF_NAME = re.compile(r"(csrf|xsrf|authenticity|_token|nonce)", re.I)
JS_LIBS = {
    "jquery": "jQuery", "react": "React", "angular": "Angular", "vue": "Vue.js",
    "bootstrap": "Bootstrap", "lodash": "Lodash", "moment": "Moment.js",
    "backbone": "Backbone.js", "ember": "Ember.js", "d3": "D3.js", "axios": "Axios",
    "modernizr": "Modernizr", "underscore": "Underscore.js", "knockout": "Knockout",
}
VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?)")


# ---------------------------------------------------------------------- #
# helpers
# ---------------------------------------------------------------------- #
def _is_crawlable(url: str) -> bool:
    path = unquote(urlsplit(url).path)
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        return last.rsplit(".", 1)[-1].lower() not in NON_HTML_EXT
    return True


def _dedup_key(url: str) -> str:
    scheme, host, port, path, query = parse_url(url)
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return urlunsplit((scheme, f"{host}:{port}" if port else host, path, query, ""))


def _parse_cookie(header: str, page_url: str) -> Optional[CookieData]:
    parts = [p.strip() for p in header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None
    attrs = {}
    flags = set()
    for p in parts[1:]:
        k, sep, v = p.partition("=")
        if sep:
            attrs[k.strip().lower()] = v.strip()
        else:
            flags.add(k.strip().lower())
    samesite = attrs.get("samesite")
    httponly = "httponly" in flags
    likely = bool(SESSION_NAME.search(name)) or (httponly and len(value) >= 16)
    return CookieData(
        name=name,
        value_masked=mask_secret(value.strip().strip('"')),
        url=page_url,
        domain=attrs.get("domain"),
        path=attrs.get("path"),
        secure="secure" in flags,
        httponly=httponly,
        samesite=samesite.capitalize() if samesite else None,
        expires=attrs.get("expires") or (f"max-age={attrs['max-age']}" if "max-age" in attrs else None),
        likely_session=likely,
    )


def _technologies(headers: dict, soup: Optional[BeautifulSoup], script_srcs: list[str]) -> list[str]:
    techs: list[str] = []
    if headers.get("server"):
        techs.append(f"Server: {headers['server'][:100]}")
    if headers.get("x-powered-by"):
        techs.append(f"X-Powered-By: {headers['x-powered-by'][:100]}")
    if soup is not None:
        for m in soup.find_all("meta", attrs={"name": re.compile("^generator$", re.I)}):
            if m.get("content"):
                techs.append(f"Generator: {str(m['content'])[:100]}")
    for src in script_srcs:
        base = unquote(urlsplit(src).path).rsplit("/", 1)[-1].lower()
        for key, label in JS_LIBS.items():
            if re.search(rf"(^|[^a-z]){key}([^a-z]|$)", base):
                v = VERSION_RE.search(base)
                techs.append(f"{label} {v.group(1)}" if v else label)
    seen, out = set(), []
    for t in techs:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _abs(base: str, ref: Optional[str]) -> Optional[str]:
    if not ref:
        return None
    ref = ref.strip()
    if not ref or ref.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#", "about:")):
        return None
    try:
        url, _ = urldefrag(urljoin(base, ref))
        if urlsplit(url).scheme.lower() not in ("http", "https"):
            return None
        return url
    except ValueError:
        return None


def _looks_like_html(res: FetchResult) -> bool:
    ct = res.content_type.lower()
    if "html" in ct:
        return True
    if not ct:
        return res.text.lstrip()[:1] == "<"
    return False


def _parse_html(text: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(text, "lxml")
    except Exception:
        return BeautifulSoup(text, "html.parser")


def build_page(res: FetchResult, requested_url: str, origin: str, depth: int) -> PageData:
    page = PageData(
        url=requested_url,
        final_url=res.final_url or requested_url,
        status_code=res.status_code or None,
        headers=res.headers,
        depth=depth,
        error=res.error,
        error_kind=res.error_kind,
        limitations=list(res.limitations),
    )
    masked_headers = []
    for raw in res.set_cookies:
        c = _parse_cookie(raw, page.final_url)
        if c:
            page.cookies.append(c)
        # never keep a raw cookie value anywhere in stored data
        first, sep, rest = raw.partition(";")
        name, eq, value = first.partition("=")
        masked_headers.append(f"{name}{eq}{mask_secret(value.strip())}{sep}{rest}")
    if "set-cookie" in page.headers:
        page.headers["set-cookie"] = "\n".join(masked_headers) if masked_headers else "***"
    if not res.ok:
        return page

    soup = None
    script_srcs: list[str] = []
    if _looks_like_html(res):
        page.html = res.text[:MAX_HTML_CHARS]
        try:
            soup = _parse_html(page.html)
            _extract(soup, page, origin, script_srcs)
        except Exception as exc:  # malformed HTML must never crash the crawl
            log.warning("HTML parse failed for %s: %s", page.final_url, exc)
            page.limitations.append("HTML could not be fully parsed")
    page.technologies = _technologies(res.headers, soup, script_srcs)
    return page


def _extract(soup: BeautifulSoup, page: PageData, origin: str, script_srcs: list[str]) -> None:
    base = page.final_url
    title = soup.find("title")
    page.title = (title.get_text(" ", strip=True)[:300]) if title else ""

    links, resources = [], []

    def add(lst, u):
        if u and u not in lst:
            lst.append(u)

    for a in soup.find_all("a", href=True):
        u = _abs(base, a.get("href"))
        if u and is_in_scope(u, origin):
            add(links, u)
    for tag, attr in (("script", "src"), ("img", "src"), ("iframe", "src")):
        for el in soup.find_all(tag):
            u = _abs(base, el.get(attr))
            add(resources, u)
            if tag == "script" and u:
                script_srcs.append(u)
    for el in soup.find_all("link", href=True):
        rel = el.get("rel") or []
        rel = [rel] if isinstance(rel, str) else rel
        if any(r.lower() == "stylesheet" for r in rel):
            add(resources, _abs(base, el.get("href")))

    for form in soup.find_all("form"):
        raw_action = form.get("action")
        action = _abs(base, raw_action) if raw_action and raw_action.strip() else base
        if not action:
            continue
        input_types, has_pw, has_csrf = [], False, False
        for inp in form.find_all(["input", "textarea", "select"]):
            itype = (inp.get("type") or ("text" if inp.name == "input" else inp.name)).lower()
            name = inp.get("name") or ""
            if itype == "password":
                has_pw = True
            if itype == "hidden" and CSRF_NAME.search(name):
                has_csrf = True
            if itype[:30] not in input_types:
                input_types.append(itype[:30])
        page.forms.append(
            FormData(
                page_url=base,
                action=action,
                method=(form.get("method") or "GET").upper()[:10],
                input_types=input_types,
                has_password=has_pw,
                has_csrf_token=has_csrf,
                is_external_action=not is_in_scope(action, origin),
            )
        )
        add(resources, action)

    page.links, page.resource_urls = links, resources


# ---------------------------------------------------------------------- #
# crawl
# ---------------------------------------------------------------------- #
def crawl(config: ScanConfig) -> list[PageData]:
    """BFS crawl of the authorized origin. Raises ScopeError only for a bad target."""
    origin = validate_target(config.target_url, config.authorized)
    start = normalize_url(config.target_url)
    scheme, host, port, _p, _q = parse_url(origin)
    resolve_and_check(host)  # fail fast on private/loopback/metadata targets

    max_pages = max(1, min(int(config.max_pages), HARD_MAX_PAGES))
    max_depth = max(0, min(int(getattr(config, "max_depth", HARD_MAX_DEPTH)), HARD_MAX_DEPTH))

    client = SafeHttpClient(origin)
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    seen = {_dedup_key(start)}
    variants: dict[str, int] = defaultdict(int)
    final_seen: set[str] = set()
    pages: list[PageData] = []

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        res = client.get(url)
        page = build_page(res, url, origin, depth)

        fkey = _dedup_key(page.final_url) if is_in_scope(page.final_url, origin) else page.final_url
        if fkey in final_seen:
            continue  # redirected onto an already-crawled page
        final_seen.add(fkey)
        seen.add(fkey)
        pages.append(page)

        if depth >= max_depth:
            continue
        for link in page.links:
            if not _is_crawlable(link):
                continue
            try:
                key = _dedup_key(link)
            except Exception:
                continue
            if key in seen:
                continue
            split = urlsplit(key)
            if split.query:
                path_key = f"{split.scheme}://{split.netloc}{split.path}"
                if variants[path_key] >= MAX_QUERY_VARIANTS:
                    continue
                variants[path_key] += 1
            seen.add(key)
            queue.append((link, depth + 1))

    if pages and scheme == "https":
        try:
            pages[0].tls_info = tls_probe(host, port or 443)
        except Exception as exc:  # tls_probe should never raise, but be safe
            pages[0].tls_info = {"verified": False, "error": str(exc)[:200],
                                 "error_kind": "unverifiable", "expires": None, "issuer": None}
    return pages
