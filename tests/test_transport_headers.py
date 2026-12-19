import unittest

from transport_headers import run_transport_header_checks


class TransportHeaderScannerTests(unittest.TestCase):
    def test_secure_page_has_no_findings(self):
        page = {
            "url": "https://example.test/",
            "status_code": 200,
            "headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            },
        }
        self.assertEqual(run_transport_header_checks([page]), [])

    def test_http_page_is_flagged(self):
        page = {"url": "http://example.test/", "status_code": 200, "headers": {}}
        findings = run_transport_header_checks([page])
        self.assertIn("P2-HTTPS-001", {item.check_id for item in findings})

    def test_missing_headers_are_reported(self):
        page = {"url": "https://example.test/", "status_code": 200, "headers": {}}
        ids = {item.check_id for item in run_transport_header_checks([page])}
        self.assertTrue({"P2-HSTS-001", "P2-CSP-001", "P2-XFO-001",
                         "P2-XCTO-001", "P2-REFERRER-001"}.issubset(ids))

    def test_csp_frame_ancestors_satisfies_xfo_check(self):
        page = {
            "url": "https://example.test/",
            "status_code": 200,
            "headers": {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
        }
        ids = {item.check_id for item in run_transport_header_checks([page])}
        self.assertNotIn("P2-XFO-001", ids)

    def test_crawler_error_is_skipped(self):
        page = {"url": "https://example.test/", "error": "timeout", "headers": {}}
        self.assertEqual(run_transport_header_checks([page]), [])

    def test_missing_header_collection_is_not_treated_as_missing_headers(self):
        page = {"url": "https://example.test/", "status_code": 200}
        self.assertEqual(run_transport_header_checks([page]), [])

    def test_header_names_are_case_insensitive(self):
        page = {
            "url": "https://example.test/",
            "status_code": 200,
            "headers": {"X-Content-Type-Options": "nosniff"},
        }
        ids = {item.check_id for item in run_transport_header_checks([page])}
        self.assertNotIn("P2-XCTO-001", ids)


if __name__ == "__main__":
    unittest.main()
