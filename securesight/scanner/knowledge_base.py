_KB = {}

def _add(check_id, title, category, explanation, impact, remediation, refs):
    _KB[check_id] = {
        "title": title,
        "category": category,
        "explanation": explanation,
        "impact": impact,
        "remediation": remediation,
        "references": refs,
    }

_add("TLS_NOT_USED", "Site Served Over Plain HTTP", "Transport",
    "This page is served over HTTP, so traffic may be readable by others on the network under certain conditions.",
    "Credentials or data sent over HTTP may increase exposure.",
    "Redirect all HTTP to HTTPS. In nginx: return 301 https://$host$request_uri;",
    ["https://owasp.org/www-project-web-security-testing-guide/"])

_add("TLS_HTTP_NO_REDIRECT", "HTTP Does Not Redirect To HTTPS", "Transport",
    "HTTP version is reachable and does not redirect to HTTPS.",
    "Users may stay on insecure version by mistake.",
    "Add 301 redirect: return 301 https://$host$request_uri;",
    ["https://developer.mozilla.org/en-US/docs/Web/Security"])

_add("TLS_CERT_INVALID", "TLS Certificate Invalid", "Transport",
    "The TLS certificate could not be validated for this host.",
    "Browsers may warn users and trust may be reduced.",
    "Install a valid certificate from a trusted CA and check hostname matches.",
    ["https://letsencrypt.org/"])

_add("TLS_CERT_UNVERIFIABLE", "TLS Certificate Could Not Be Verified", "Transport",
    "Certificate verification could not be completed in this passive scan.",
    "Needs manual verification, no conclusion can be drawn from this alone.",
    "Manually check certificate in browser and renew if needed.",
    ["https://letsencrypt.org/"])

_add("TLS_CERT_EXPIRING_SOON", "TLS Certificate Expiring Soon", "Transport",
    "Certificate expires soon and may cause errors if not renewed.",
    "If it expires, users may see warnings.",
    "Renew certificate and enable auto-renewal.",
    ["https://letsencrypt.org/"])

_add("HDR_HSTS_MISSING", "HSTS Header Missing", "Headers",
    "Strict-Transport-Security header was not observed. This may increase exposure under certain conditions.",
    "Browser may allow future HTTP visits.",
    'nginx: add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"])

_add("HDR_HSTS_WEAK", "HSTS Header Weak", "Headers",
    "HSTS is present but with short max-age or missing includeSubDomains.",
    "Protection may be limited.",
    "Use: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"])

_add("HDR_CSP_MISSING", "Content-Security-Policy Missing", "Headers",
    "No CSP was observed. CSP may help limit impact of certain injection issues.",
    "Missing CSP may increase exposure under certain conditions.",
    "Express: app.use(helmet.contentSecurityPolicy({directives:{defaultSrc:[\"'self'\"]}}))",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"])

_add("HDR_CSP_WEAK", "Content-Security-Policy Weak", "Headers",
    "CSP is present but allows unsafe-inline, unsafe-eval or * sources.",
    "Protection may be weaker than intended.",
    "Remove unsafe-inline / * and allow only trusted sources.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"])

_add("HDR_CSP_REPORT_ONLY", "CSP In Report-Only Mode", "Headers",
    "CSP is only in Report-Only mode, so it does not block.",
    "No blocking is applied, only reporting.",
    "Move to enforced Content-Security-Policy header after testing.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"])

_add("HDR_XFO_MISSING", "X-Frame-Options Missing", "Headers",
    "X-Frame-Options was not observed. This may increase exposure to clickjacking under certain conditions.",
    "Page may be framed by other sites.",
    "Add: X-Frame-Options: DENY or use frame-ancestors in CSP.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"])

_add("HDR_XFO_WEAK", "X-Frame-Options Weak", "Headers",
    "X-Frame-Options allows framing from other origins.",
    "Clickjacking protection may be limited.",
    "Use DENY or SAMEORIGIN.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"])

_add("HDR_XCTO_MISSING", "X-Content-Type-Options Missing", "Headers",
    "X-Content-Type-Options header was not observed.",
    "Browser may sniff content type.",
    "Add: X-Content-Type-Options: nosniff",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"])

_add("HDR_XCTO_INVALID", "X-Content-Type-Options Invalid", "Headers",
    "X-Content-Type-Options header has an unexpected value and may not prevent MIME sniffing under certain conditions.",
    "May increase exposure to MIME-sniffing issues under certain conditions.",
    "Set header to: X-Content-Type-Options: nosniff",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"])

_add("HDR_REFERRER_MISSING", "Referrer-Policy Missing", "Headers",
    "Referrer-Policy was not observed.",
    "Full URL may leak in referrer under certain conditions.",
    "Add: Referrer-Policy: strict-origin-when-cross-origin",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"])

_add("HDR_REFERRER_WEAK", "Referrer-Policy Weak", "Headers",
    "Referrer-Policy allows full URL to be sent.",
    "Sensitive path may leak.",
    "Use: Referrer-Policy: strict-origin-when-cross-origin",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"])

_add("COOKIE_NO_SECURE", "Cookie Without Secure Flag", "Cookies",
    "A cookie was set without Secure flag. On HTTPS sites this may increase exposure.",
    "Cookie may be sent over HTTP if user visits HTTP version.",
    "Set cookie with Secure; SameSite=Lax. Express: res.cookie('id', v, {secure:true, httpOnly:true, sameSite:'lax'})",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"])

_add("COOKIE_NO_HTTPONLY", "Cookie Without HttpOnly Flag", "Cookies",
    "A cookie was set without HttpOnly. This may increase exposure if XSS occurs.",
    "JavaScript may be able to read the cookie.",
    "Set HttpOnly flag on session cookies.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"])

_add("COOKIE_NO_SAMESITE", "Cookie Without SameSite", "Cookies",
    "A cookie was set without SameSite attribute.",
    "May increase exposure to cross-site request issues under certain conditions.",
    "Set SameSite=Lax or Strict. SameSite=None requires Secure.",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"])

_add("COOKIE_SAMESITE_NONE_INSECURE", "Cookie SameSite=None Without Secure", "Cookies",
    "A cookie uses SameSite=None but is not marked Secure, so browsers may reject it and it can be sent over HTTP.",
    "Cross-site cookie may be exposed on insecure connections.",
    "Set both: SameSite=None; Secure (or use SameSite=Lax if cross-site use is not needed).",
    ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"])

_add("MIXED_ACTIVE", "Active Mixed Content", "Mixed Content",
    "An HTTPS page loads a script, stylesheet, iframe or form over HTTP.",
    "Active content over HTTP may be modified and may increase exposure.",
    "Change all http:// resource URLs to https:// and serve them over HTTPS.",
    ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"])

_add("MIXED_PASSIVE", "Passive Mixed Content", "Mixed Content",
    "An HTTPS page loads an image, audio or video over HTTP.",
    "Passive content may leak referrer or show broken content.",
    "Change http:// image/audio/video URLs to https://.",
    ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"])

_add("FORM_PASSWORD_OVER_HTTP", "Password Form Over HTTP", "Forms",
    "A form with a password field submits over HTTP or is on an HTTP page.",
    "Password may be readable on network under certain conditions.",
    'Serve form over HTTPS and use action="https://..." with method="post".',
    ["https://owasp.org/www-community/controls/"])

_add("FORM_SENSITIVE_OVER_HTTP", "Sensitive Form Over HTTP", "Forms",
    "A form with email / phone / card-like fields submits over HTTP.",
    "Sensitive data may increase exposure.",
    "Use HTTPS for all forms collecting personal data.",
    ["https://owasp.org/www-community/controls/"])

_add("FORM_PASSWORD_GET", "Password Field In GET Form", "Forms",
    "A password field is inside a form using GET method.",
    "Password may appear in URL, logs and history.",
    "Change form method to POST and use HTTPS.",
    ["https://owasp.org/www-community/controls/"])

_add("INFO_SERVER_VERSION", "Server Version Disclosed", "Information Disclosure",
    "Server header discloses a version number, e.g. nginx/1.18.0.",
    "Version info may help attacker narrow down known issues, but alone does not mean exploit.",
    "nginx: server_tokens off; Apache: ServerTokens Prod",
    ["https://owasp.org/www-project-web-security-testing-guide/"])

_add("INFO_POWERED_BY", "Technology Header Disclosed", "Information Disclosure",
    "X-Powered-By or similar header discloses technology/version.",
    "May increase exposure by revealing stack details.",
    "Remove X-Powered-By header. Express: app.disable('x-powered-by')",
    ["https://owasp.org/www-project-web-security-testing-guide/"])

_add("SRI_MISSING", "Subresource Integrity Missing", "Content",
    "An external script or stylesheet is loaded without an integrity attribute. If the third-party host is compromised, an attacker could change the file and run code on your site.",
    "A compromised third-party file may run malicious code in visitors' browsers.",
    'Add integrity="sha384-..." and crossorigin="anonymous" to external <script> and <link rel="stylesheet"> tags.',
    ["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"])

_add("INFO_GENERATOR", "Generator Meta Tag Exposes CMS Version", "Information Disclosure",
    "Page exposes generator / CMS version in meta tag, e.g. WordPress 6.5.",
    "Version info may help attacker narrow down known issues, but alone does not mean exploit.",
    "Remove generator meta tag or hide version. WordPress: remove_action('wp_head', 'wp_generator');",
    ["https://owasp.org/www-project-web-security-testing-guide/"])

_add("INFO_SERVER", "Server Header Disclosed", "Information Disclosure",
    "Server header discloses server software.",
    "May reveal stack details.",
    "Hide server version. nginx: server_tokens off; Apache: ServerTokens Prod",
    ["https://owasp.org/www-project-web-security-testing-guide/"])

_add("FORM_INSECURE", "Insecure Form", "Forms",
    "A form with password field uses GET method or is on HTTP page.",
    "Password may appear in URL, logs and history.",
    "Change form method to POST and use HTTPS.",
    ["https://owasp.org/www-community/controls/"])

_add("MIXED_CONTENT", "Mixed Content", "Mixed Content",
    "An HTTPS page loads content over HTTP.",
    "Content over HTTP may be modified.",
    "Change all http:// resource URLs to https://.",
    ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"])

def get(check_id: str) -> dict:
    return _KB.get(check_id, {
        "title": check_id, "category": "General",
        "explanation": "No description available.",
        "impact": "Unknown.", "remediation": "Review manually.",
        "references": []
    })

def all_ids():
    return list(_KB.keys())
