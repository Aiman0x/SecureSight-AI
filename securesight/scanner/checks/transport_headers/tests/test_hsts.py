import json
from models import PageData
from scanner.checks.transport_headers.hsts import check

def load(n): return [PageData(**x) for x in json.load(open(f"tests/fixtures/pages/{n}.json"))]

def test_good_no_findings():
    assert check(load("good")) == []

def test_bad_has_findings():
    ids = {f.check_id for f in check(load("bad"))}
    assert ids == {"HDR_HSTS_WEAK"}                  # only the https bad page; http pages are ignored

def test_unknown_no_findings():
    assert check(load("unknown")) == []

def test_max_age_zero_is_weak():
    p = PageData(url="https://a.t/", final_url="https://a.t/", status_code=200,
                 headers={"content-type": "text/html", "strict-transport-security": "max-age=0"})
    assert [f.check_id for f in check([p])] == ["HDR_HSTS_WEAK"]
