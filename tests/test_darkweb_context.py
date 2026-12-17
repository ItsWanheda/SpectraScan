"""Deadline and response-size regression tests for Dark Web OSINT."""
import time
import unittest
from unittest.mock import patch

from modules.darkweb import _bounded_get, domain_intelligence
from modules.scan_config import ScanCancelled, ScanContext, ScanTimedOut


class FakeResponse:
    def __init__(self, chunks):
        self.headers = {}
        self.chunks = chunks
        self.closed = False
        self._content = b""
        self._content_consumed = False

    def iter_content(self, chunk_size=65536):
        yield from self.chunks

    def close(self):
        self.closed = True


class TestDarkWebDeadlines(unittest.TestCase):
    def test_http_request_uses_remaining_context_deadline(self):
        response = FakeResponse([b"body"])
        context = ScanContext(timeout=5.0)
        context.start()
        with patch("modules.darkweb.requests.get", return_value=response) as request:
            result = _bounded_get(
                "https://example.test", scan_context=context, max_body=32
            )
        self.assertIs(result, response)
        self.assertLessEqual(request.call_args.kwargs["timeout"][0], 5.0)
        self.assertLessEqual(request.call_args.kwargs["timeout"][1], 5.0)
        self.assertTrue(response.closed)
        self.assertEqual(response._content, b"body")

    def test_http_connect_timeout_is_classified_by_global_deadline(self):
        context = ScanContext(timeout=0.005)

        def delayed_timeout(*args, **kwargs):
            time.sleep(0.02)
            raise TimeoutError("simulated network timeout")

        with patch("modules.darkweb.requests.get", side_effect=delayed_timeout):
            with self.assertRaises(ScanTimedOut):
                _bounded_get("https://example.test", scan_context=context)

    def test_http_request_rejects_cancelled_context_before_connect(self):
        context = ScanContext(timeout=5)
        context.cancel("cancelled")
        with patch("modules.darkweb.requests.get") as request:
            with self.assertRaises(ScanCancelled):
                _bounded_get("https://example.test", scan_context=context)
        request.assert_not_called()

    def test_http_response_body_limit_closes_response(self):
        response = FakeResponse([b"1234", b"5678"])
        with patch("modules.darkweb.requests.get", return_value=response):
            with self.assertRaises(ValueError):
                _bounded_get("https://example.test", max_body=6)
        self.assertTrue(response.closed)

    def test_redirect_analysis_propagates_cancelled_context(self):
        from modules.darkweb import analyze_redirects

        context = ScanContext(timeout=5)
        context.cancel("cancelled")
        with patch("modules.darkweb.requests.get") as request:
            with self.assertRaises(ScanCancelled):
                analyze_redirects(
                    "https://example.test", scan_context=context
                )
        request.assert_not_called()

    def test_full_recon_returns_partial_cancelled_report(self):
        from modules.darkweb import full_recon

        context = ScanContext(timeout=5)
        context.cancel("cancelled")
        report = full_recon("example.test", scan_context=context)
        self.assertEqual(report["status"], "cancelled")
        self.assertTrue(report["partial"])
        self.assertTrue(report["errors"][0].startswith("cancelled:"))

    def test_btc_lookup_propagates_cancelled_context_before_connect(self):
        from modules.darkweb import btc_first_seen

        context = ScanContext(timeout=5)
        context.cancel("cancelled")
        with patch("modules.darkweb.requests.get") as request:
            with self.assertRaises(ScanCancelled):
                btc_first_seen(
                    "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                    scan_context=context,
                )
        request.assert_not_called()

    def test_domain_dns_scan_propagates_cancelled_context(self):
        context = ScanContext(timeout=5)
        context.cancel("cancelled")
        with self.assertRaises(ScanCancelled):
            domain_intelligence("example.test", scan_context=context)


if __name__ == "__main__":
    unittest.main()
