"""Web-enumerator bounds, session cleanup and cancellation tests."""
import tempfile
import unittest
from pathlib import Path

from modules.scan_config import ScanContext
from modules.web_enumerator import MAX_WORDLIST_BYTES, WebEnumerator


class TestWebEnumeratorHardening(unittest.TestCase):
    def test_base_url_rejects_credentials_and_invalid_ports(self):
        for url in (
            "http://user:password@example.test",
            "http://example.test:99999",
            "ftp://example.test",
            "http://",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    WebEnumerator(url, "wordlist.txt")

    def test_wordlist_must_be_regular_file_and_size_bounded(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wordlist.txt"
            path.write_text("health\n", encoding="utf-8")
            enumerator = WebEnumerator("http://127.0.0.1", str(path))
            self.assertEqual(enumerator.load_wordlist(), ["health"])

            path.write_bytes(b"x" * (MAX_WORDLIST_BYTES + 1))
            self.assertEqual(enumerator.load_wordlist(), [])
            self.assertEqual(enumerator.errors[-1]["category"], "wordlist_too_large")

    def test_wordlist_filters_traversal_control_and_external_urls(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wordlist.txt"
            path.write_text(
                "health\n../secret\nhttps://evil.example\nfolder/../secret\n"
                "bad\\path\nvalid\n",
                encoding="utf-8",
            )
            enumerator = WebEnumerator("http://127.0.0.1", str(path))
            self.assertEqual(enumerator.load_wordlist(), ["health", "valid"])

    def test_wordlist_with_invalid_utf8_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wordlist.txt"
            path.write_bytes(b"valid\n\xffinvalid\n")
            enumerator = WebEnumerator("http://127.0.0.1", str(path))
            self.assertEqual(enumerator.load_wordlist(), [])
            self.assertEqual(
                enumerator.errors[-1]["category"],
                "wordlist_encoding_error",
            )

    def test_expired_scan_context_stops_before_requests(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wordlist.txt"
            path.write_text("health\nstatus\n", encoding="utf-8")
            context = ScanContext(timeout=0.001)
            enumerator = WebEnumerator(
                "http://127.0.0.1",
                str(path),
                scan_context=context,
                request_rate=100,
            )
            context.start()
            import time
            time.sleep(0.01)
            self.assertEqual(enumerator.run(), [])
            self.assertTrue(any(error["category"] == "scan_timeout" for error in enumerator.errors))


if __name__ == "__main__":
    unittest.main()
