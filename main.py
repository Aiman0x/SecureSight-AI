# main.py - SecureSight-AI CLI
import sys
import json
import ssl
import urllib.request
import http.cookiejar
from urllib.parse import urlparse

from scanner.engine import run_scan

def fetch_page(url):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.addheaders = [("User-Agent", "SecureSight-AI/1.0")]
    ctx = ssl.create_default_context()
    tls_info = {}
    try:
        with opener.open(url, timeout=20) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            headers = dict(resp.headers.items())
            final_url = resp.geturl()
    except Exception as e:
        print(f"Fetch failed: {e}")
        return None
    cookies = []
    for c in cj:
        cookies.append({"name": c.name, "secure": bool(c.secure), "httponly": c.has_nonstandard_attr("HttpOnly") or "httponly" in str(c).lower(), "samesite": None})
    # TLS info - basic
    try:
        host = urlparse(final_url).hostname
        conn = ctx.wrap_socket(__import__("socket").create_connection((host, 443), timeout=10), server_hostname=host)
        cert = conn.getpeercert()
        tls_info = {"version": conn.version(), "cert_expired": False, "cert_invalid": False, "self_signed": False}
        conn.close()
    except Exception:
        tls_info = {}
    return {"final_url": final_url, "url": url, "headers": headers, "html": html, "cookies": cookies, "tls": tls_info}

def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <url>")
        print("Example: python main.py https://example.com")
        return
    url = sys.argv[1]
    if not url.startswith("http"):
        url = "https://" + url
    print(f"Scanning: {url} ...")
    page = fetch_page(url)
    if not page:
        return
    findings, errors = run_scan([page])
    print(f"\nFindings: {len(findings)} | Errors: {errors}")
    print("-" * 60)
    for f in findings:
        print(f"[{f.get('severity', '?')}] {f.get('check_id')} - {f.get('evidence', '')[:120]}")
    print("-" * 60)
    with open("report.json", "w", encoding="utf-8") as fp:
        json.dump(findings, fp, indent=2)
    print("Saved: report.json")

if __name__ == "__main__":
    main()