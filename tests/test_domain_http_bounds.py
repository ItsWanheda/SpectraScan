"""Bounded passive HTTP response handling tests."""
import time
import unittest
from unittest.mock import patch

import SpectraScan
from modules.scan_config import ScanContext, ScanCancelled, ScanTimedOut
from modules.dns_zone import DNSZone


class FakeResponse:
    def __init__(self, chunks, headers=None):
        self.headers = headers or {}
        self.chunks = chunks
        self.closed = False
        self._content = None
        self._content_consumed = False

    def iter_content(self, chunk_size=65536):
        yield from self.chunks

    def close(self):
        self.closed = True

    @property
    def text(self):
        return self._content.decode("utf-8")


class TestDomainHttpResponseBounds(unittest.TestCase):
    def test_declared_oversized_response_is_closed_before_reading(self):
        response = FakeResponse([b"should not be consumed"], {"Content-Length": "999"})
        with patch("requests.get", return_value=response) as request:
            with patch.object(SpectraScan.DomainScanner, "MAX_HTTP_RESPONSE_BYTES", 8):
                result = SpectraScan.DomainScanner._http("https://example.test")
        self.assertIsNone(result)
        self.assertTrue(response.closed)
        request.assert_called_once()
        self.assertTrue(request.call_args.kwargs["stream"])

    def test_streamed_response_is_capped_even_without_content_length(self):
        response = FakeResponse([b"123456", b"789"])
        with patch("requests.get", return_value=response):
            with patch.object(SpectraScan.DomainScanner, "MAX_HTTP_RESPONSE_BYTES", 8):
                result = SpectraScan.DomainScanner._http("https://example.test")
        self.assertIsNone(result)
        self.assertTrue(response.closed)

    def test_http_timeout_uses_remaining_scan_deadline(self):
        response = FakeResponse([b"bounded"])
        context = ScanContext(timeout=0.25)
        context.start()
        with patch("requests.get", return_value=response) as request:
            with patch.object(SpectraScan.DomainScanner, "MAX_HTTP_RESPONSE_BYTES", 32):
                result = SpectraScan.DomainScanner._http(
                    "https://example.test", scan_context=context
                )
        self.assertIs(result, response)
        self.assertLessEqual(request.call_args.kwargs["timeout"][0], 0.25)
        self.assertLessEqual(request.call_args.kwargs["timeout"][1], 0.25)

    def test_http_stream_checks_cancellation_and_closes_response(self):
        class SlowResponse(FakeResponse):
            def iter_content(self, chunk_size=65536):
                time.sleep(0.03)
                yield b"late chunk"

        response = SlowResponse([])
        context = ScanContext(timeout=0.005)
        with patch("requests.get", return_value=response):
            with self.assertRaises(ScanTimedOut):
                SpectraScan.DomainScanner._http(
                    "https://example.test", scan_context=context
                )
        self.assertTrue(response.closed)

    def test_domain_scan_returns_partial_result_when_cancelled(self):
        context = ScanContext(timeout=30)
        context.cancel("cancelled")
        report = SpectraScan.DomainScanner.scan(
            "example.test", SpectraScan.ReportManager(), scan_context=context
        )
        self.assertEqual(report["status"], "cancelled")
        self.assertTrue(report["partial"])
        self.assertEqual(report["errors"][0]["category"], "cancelled")

    def test_dns_zone_scan_propagates_pre_cancelled_context(self):
        context = ScanContext(timeout=30)
        context.cancel("cancelled")
        with self.assertRaises(ScanCancelled):
            DNSZone.scan("example.test", scan_context=context)

    def test_response_within_limit_remains_readable_after_connection_cleanup(self):
        response = FakeResponse([b"bounded ", b"response"])
        with patch("requests.get", return_value=response):
            with patch.object(SpectraScan.DomainScanner, "MAX_HTTP_RESPONSE_BYTES", 32):
                result = SpectraScan.DomainScanner._http("https://example.test")
        self.assertIs(result, response)
        self.assertTrue(response.closed)
        self.assertTrue(response._content_consumed)
        self.assertEqual(response.text, "bounded response")


if __name__ == "__main__":
    unittest.main()
