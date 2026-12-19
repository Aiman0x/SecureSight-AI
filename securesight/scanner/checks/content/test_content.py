from types import SimpleNamespace

from securesight.scanner.checks.content import csp, sri, mixed_content, forms, server_info

def make_page(url="https://example.com/", html="", headers=None, forms_list=None):
    return SimpleNamespace(
        url=url,
        final_url=url,
        html=html,
        headers=headers or {},
        forms=forms_list or [],
    )

def test_csp_meta_unsafe_inline():
    html = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'unsafe-inline\'">'
    out = csp.check([make_page(html=html)])
    assert len(out) == 1
    assert out[0].check_id == "HDR_CSP_WEAK" if hasattr(out[0], "check_id") else "HDR_CSP_WEAK" in str(out[0])

def test_sri_missing():
    html = '<script src="https://cdn.example.com/lib.js"></script>'
    out = sri.check([make_page(html=html)])
    assert len(out) == 1

def test_mixed_content():
    html = '<img src="http://example.com/a.png">'
    out = mixed_content.check([make_page(html=html)])
    assert len(out) == 1

def test_forms_password_get():
    form = {"action": "/login", "method": "get", "inputs": [{"type": "password"}]}
    out = forms.check([make_page(forms_list=[form])])
    assert len(out) == 1

def test_server_info_generator():
    html = '<meta name="generator" content="WordPress 6.5">'
    headers = {"Server": "Apache/2.4.41", "X-Powered-By": "PHP/8.1"}
    out = server_info.check([make_page(html=html, headers=headers)])
    # Server + Powered-By + Generator = 3 findings
    assert len(out) >= 3
