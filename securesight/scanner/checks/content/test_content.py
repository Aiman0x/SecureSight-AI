from types import SimpleNamespace

from scanner.checks.content import csp, sri, mixed_content, forms, server_info


def make_page(url="https://example.com/", html="", headers=None, forms_list=None):
    return SimpleNamespace(
        url=url,
        final_url=url,
        status_code=200,
        error=None,
        html=html,
        headers=headers or {},
        forms=forms_list or [],
    )


def make_form(action="/login", method="get", input_types=("password",)):
    return SimpleNamespace(
        page_url="https://example.com/",
        action=action,
        method=method,
        input_types=list(input_types),
        has_password="password" in input_types,
    )
def ids(findings):
    return [getattr(f, "check_id", None) for f in findings]


def test_csp_meta_unsafe_inline():
    html = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'unsafe-inline\'">'
    out = csp.check([make_page(html=html)])
    assert len(out) == 1


def test_sri_missing():
    html = '<script src="https://cdn.example.com/lib.js"></script>'
    out = sri.check([make_page(html=html)])
    assert len(out) == 1


def test_mixed_content():
    html = '<img src="http://example.com/a.png">'
    out = mixed_content.check([make_page(html=html)])
    assert len(out) == 1


def test_forms_password_get():
    out = forms.check([make_page(forms_list=[make_form()])])
    assert len(out) >= 1


def test_server_info_generator():
    html = '<meta name="generator" content="WordPress 6.5">'
    headers = {"Server": "Apache/2.4.41", "X-Powered-By": "PHP/8.1"}
    out = server_info.check([make_page(html=html, headers=headers)])
    assert len(out) >= 2