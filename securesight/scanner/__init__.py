from .cookies import check as _c1
from .mixed_content import check as _c2
from .forms import check as _c3
from .server_info import check as _c4

def run_content_checks(pages):
    out, errors = [], []
    for fn in [_c1, _c2, _c3, _c4]:
        try:
            out.extend(fn(pages))
        except Exception as e:
            errors.append(str(e))
    return out, errors
