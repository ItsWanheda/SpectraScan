"""Deterministic malformed-input fuzz corpus for protocol parsers."""
import random
import unittest

from modules.rtsp_enum import _parse_response as parse_rtsp
from modules.sip_enum import _parse_sip_response as parse_sip
from modules.snmp_enum import SNMPError, _parse_response as parse_snmp


class TestProtocolParserFuzzRegression(unittest.TestCase):
    def test_sip_parser_rejects_malformed_corpus_without_unexpected_exceptions(self):
        rng = random.Random(20261216)
        payloads = [b"", b"\x00", b"SIP/2.0 200 OK\r\n\r\n"]
        payloads.extend(
            bytes(rng.randrange(256) for _ in range(rng.randrange(0, 160)))
            for _ in range(400)
        )
        for payload in payloads:
            with self.subTest(length=len(payload)):
                try:
                    parsed = parse_sip(payload)
                    self.assertIn("status_code", parsed)
                except ValueError:
                    pass

    def test_rtsp_parser_rejects_malformed_corpus_without_unexpected_exceptions(self):
        rng = random.Random(20261217)
        payloads = [b"", b"RTSP/1.0 200 OK\r\n\r\n"]
        payloads.extend(
            bytes(rng.randrange(256) for _ in range(rng.randrange(0, 192)))
            for _ in range(400)
        )
        for payload in payloads:
            with self.subTest(length=len(payload)):
                try:
                    parsed = parse_rtsp(payload)
                    self.assertIn("status_code", parsed)
                except ValueError:
                    pass

    def test_snmp_parser_rejects_malformed_corpus_without_unexpected_exceptions(self):
        rng = random.Random(20261218)
        payloads = [b"", b"\x30\x00"]
        payloads.extend(
            bytes(rng.randrange(256) for _ in range(rng.randrange(0, 160)))
            for _ in range(400)
        )
        for payload in payloads:
            with self.subTest(length=len(payload)):
                try:
                    parse_snmp(payload)
                except SNMPError:
                    pass


if __name__ == "__main__":
    unittest.main()
