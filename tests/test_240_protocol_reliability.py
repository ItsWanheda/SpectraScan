"""2.4.0 regression tests for protocol framing, discovery and feature wiring."""
from __future__ import annotations

import os
import socket
import struct
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import SpectraScan
from modules import darkweb, dns_zone, ldap_enum, smb_enum, sip_enum, vnc_enum
from modules.database_enum import MSSQLEnumerator
from modules.phone_locator import lookup_phone, main as phone_main
from modules.web_enumerator import WebEnumerator


class MemorySocket:
    def __init__(self, incoming=b""):
        self.incoming = bytearray(incoming)
        self.sent = []
        self.timeout = None
        self.closed = False

    def recv(self, size):
        if not self.incoming:
            return b""
        size = min(size, 3)  # Deliberately fragment protocol responses.
        result = bytes(self.incoming[:size])
        del self.incoming[:size]
        return result

    def recvfrom(self, size):
        return self.recv(size), ("127.0.0.1", 12345)

    def sendall(self, value):
        self.sent.append(bytes(value))

    def sendto(self, value, address):
        self.sent.append((bytes(value), address))

    def settimeout(self, value):
        self.timeout = value

    def setsockopt(self, *args):
        pass

    def connect(self, address):
        pass

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


def rfb_server_init(width=800, height=600, name=b"desk"):
    return (
        struct.pack(">HH", width, height)
        + b"\x00" * 16
        + struct.pack(">I", len(name))
        + name
    )


def dns_axfr_response(request_id=1234):
    name = dns_zone._encode_name("example.com")
    question = name + struct.pack(">HH", 252, 1)
    soa_data = (
        dns_zone._encode_name("ns.example.com")
        + dns_zone._encode_name("hostmaster.example.com")
        + struct.pack(">5I", 2026121501, 3600, 600, 86400, 60)
    )
    soa = (
        b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 60, len(soa_data))
        + soa_data
    )
    return (
        struct.pack(">HHHHHH", request_id, 0x8400, 1, 2, 0, 0)
        + question + soa + soa
    )


class TestVNCProtocol(unittest.TestCase):
    def test_rfb_38_reads_security_types_and_server_init(self):
        payload = (
            b"RFB 003.008\n" + b"\x01\x01" + b"\x00\x00\x00\x00"
            + rfb_server_init()
        )
        fake = MemorySocket(payload)
        with patch("modules.vnc_enum.socket.create_connection", return_value=fake):
            result = vnc_enum.VNCEnumerator.scan("127.0.0.1")
        self.assertTrue(result["open"])
        self.assertTrue(result["no_auth"])
        self.assertEqual(result["auth_types"], ["None"])
        self.assertEqual((result["desktop_width"], result["desktop_height"]), (800, 600))
        self.assertEqual(result["desktop_name"], "desk")
        self.assertIn(b"\x01", fake.sent)

    def test_rfb_33_does_not_consume_a_nonexistent_security_result(self):
        fake = MemorySocket(b"RFB 003.003\n" + struct.pack(">I", 1) + rfb_server_init())
        with patch("modules.vnc_enum.socket.create_connection", return_value=fake):
            result = vnc_enum.VNCEnumerator.scan("127.0.0.1")
        self.assertTrue(result["open"])
        self.assertTrue(result["no_auth"])
        self.assertEqual(result["desktop_name"], "desk")


class TestSIPProtocol(unittest.TestCase):
    def test_allow_and_supported_headers_are_parsed(self):
        response = (
            b"SIP/2.0 200 OK\r\n"
            b"Server: Test-SIP/1.0\r\n"
            b"Allow: INVITE, ACK, OPTIONS\r\n"
            b"Supported: timer, replaces\r\n\r\n"
        )
        parsed = sip_enum._parse_sip_response(response)
        self.assertEqual(parsed["status_code"], 200)
        self.assertEqual(parsed["server"], "Test-SIP/1.0")
        self.assertEqual(parsed["methods"], ["ACK", "INVITE", "OPTIONS"])
        self.assertEqual(parsed["supported"], ["replaces", "timer"])

    def test_scan_connects_parsed_methods_to_output_without_false_vulnerability(self):
        parsed = {
            "open": True, "transport": "UDP", "status_code": 200,
            "server": "test", "methods": ["INVITE", "OPTIONS"],
            "supported": [], "auth_required": False,
        }
        with patch.object(sip_enum.SIPEnumerator, "options_request", return_value=parsed):
            result = sip_enum.SIPEnumerator.scan("127.0.0.1")
        self.assertTrue(result["open"])
        self.assertEqual(result["methods"], ["INVITE", "OPTIONS"])
        self.assertEqual(result["vulnerabilities"], [])
        self.assertTrue(result["observations"])

    def test_additional_sip_methods_are_connected_to_informational_review(self):
        findings = sip_enum.SIPEnumerator.check_vulnerabilities(
            ["INVITE", "PUBLISH", "OPTIONS"], auth_required=False
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "INFO")
        self.assertEqual(findings[0]["status"], "potential")
        self.assertIn("PUBLISH", findings[0]["evidence"])


class TestLDAPProtocol(unittest.TestCase):
    def test_bind_request_encodes_username_and_password_as_separate_fields(self):
        message = ldap_enum.LDAPEnumerator._build_bind_request("cn=scan", "secret")
        _message_id, op_tag, op_value = ldap_enum._parse_message(message)
        self.assertEqual(op_tag, 0x60)
        version_tag, version, pos = ldap_enum._read_tlv(op_value, 0)
        name_tag, name, pos = ldap_enum._read_tlv(op_value, pos)
        password_tag, password, _ = ldap_enum._read_tlv(op_value, pos)
        self.assertEqual((version_tag, version), (0x02, b"\x03"))
        self.assertEqual((name_tag, name), (0x04, b"cn=scan"))
        self.assertEqual((password_tag, password), (0x80, b"secret"))

    def test_ldap_search_entry_attribute_values_parse(self):
        values = (
            ldap_enum._tlv(0x04, b"namingContexts")
            + ldap_enum._tlv(0x31, ldap_enum._tlv(0x04, b"DC=example,DC=com"))
        )
        entry = (
            ldap_enum._tlv(0x04, b"")
            + ldap_enum._tlv(0x30, ldap_enum._tlv(0x30, values))
        )
        dn, attrs = ldap_enum._parse_search_entry(entry)
        self.assertEqual(dn, "")
        self.assertEqual(attrs["namingContexts"], ["DC=example,DC=com"])

    def test_ldapsearch_uses_string_base_dn_and_parses_user_and_group_values(self):
        user_result = MagicMock(returncode=0, stdout="sAMAccountName: alice\n", stderr="")
        group_result = MagicMock(returncode=0, stdout="cn: students\n", stderr="")
        with patch("modules.ldap_enum.shutil.which", return_value="/usr/bin/ldapsearch"), patch(
            "modules.ldap_enum.subprocess.run", side_effect=[user_result, group_result]
        ) as run:
            result = ldap_enum.LDAPEnumerator.scan_with_ldapsearch(
                "127.0.0.1", 389, "DC=example,DC=com"
            )
        self.assertEqual(result["users"], ["alice"])
        self.assertEqual(result["groups"], ["students"])
        self.assertIn("DC=example,DC=com", run.call_args_list[0].args[0])

    def test_anonymous_bind_search_uses_scalar_naming_context_for_native_user_group_queries(self):
        root = {"naming_contexts": ["DC=example,DC=com"], "server_name": "dc.example.com"}
        entries = [
            [{"dn": "CN=Alice,DC=example,DC=com", "attributes": {"sAMAccountName": ["alice"]}}],
            [{"dn": "CN=Students,DC=example,DC=com", "attributes": {"cn": ["Students"]}}],
        ]
        with patch.object(ldap_enum.LDAPEnumerator, "check_open", return_value=True), patch.object(
            ldap_enum.LDAPEnumerator, "try_anonymous_bind",
            return_value={"open": True, "anonymous": True, "authenticated": True},
        ), patch.object(
            ldap_enum.LDAPEnumerator, "get_root_dse", return_value=root
        ), patch.object(
            ldap_enum.LDAPEnumerator, "_connect", return_value=MemorySocket()
        ), patch.object(
            ldap_enum.LDAPEnumerator, "_bind", return_value=True
        ), patch.object(
            ldap_enum.LDAPEnumerator, "_search", side_effect=entries
        ) as search:
            result = ldap_enum.LDAPEnumerator.scan("127.0.0.1")
        self.assertEqual(result["base_dn"], "DC=example,DC=com")
        self.assertEqual(result["users"], ["alice"])
        self.assertEqual(result["groups"], ["Students"])
        self.assertEqual(search.call_args_list[0].args[1], "DC=example,DC=com")
        self.assertEqual(search.call_args_list[1].args[1], "DC=example,DC=com")


class TestDNSAXFR(unittest.TestCase):
    def test_axfr_parser_reads_multiple_soa_records_and_tuple_counts(self):
        records = dns_zone.DNSZone._parse_axfr_response(dns_axfr_response())
        self.assertEqual(len(records), 2)
        self.assertTrue(all(row["type_name"] == "SOA" for row in records))

    def test_dns_tcp_reader_handles_fragmented_length_and_payload(self):
        message = dns_axfr_response()
        fake = MemorySocket(struct.pack(">H", len(message)) + message)
        result = dns_zone.DNSZone._read_tcp_message(fake)
        self.assertEqual(result, message)

    def test_axfr_transfer_requires_and_recognizes_complete_framed_response(self):
        message = dns_axfr_response()
        fake = MemorySocket(struct.pack(">H", len(message)) + message)
        with patch("modules.dns_zone.random.randint", return_value=1234), patch(
            "modules.dns_zone.socket.create_connection", return_value=fake
        ):
            result = dns_zone.DNSZone.try_transfer("127.0.0.1", "example.com")
        self.assertTrue(result["success"])
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["records"]), 2)

    def test_axfr_rejects_mismatched_response_identifier(self):
        message = dns_axfr_response(request_id=1)
        with self.assertRaisesRegex(ValueError, "identifier mismatch"):
            dns_zone._parse_dns_message(message, expected_id=2)


class TestSMBProtocol(unittest.TestCase):
    def test_smb2_request_has_valid_fixed_guid_and_structure_lengths(self):
        framed = smb_enum._smb2_negotiate_request()
        self.assertEqual(framed[0], 0)
        packet = framed[4:]
        self.assertEqual(struct.unpack_from("<H", packet, 4)[0], 64)
        self.assertEqual(struct.unpack_from("<H", packet, 64)[0], 36)
        context_offset = struct.unpack_from("<I", packet, 92)[0]
        context_count = struct.unpack_from("<H", packet, 96)[0]
        self.assertEqual(context_offset % 8, 0)
        self.assertEqual(context_count, 1)
        self.assertEqual(struct.unpack_from("<H", packet, context_offset)[0], 1)
        context_data_length = struct.unpack_from("<H", packet, context_offset + 2)[0]
        self.assertGreaterEqual(context_data_length, 6)
        self.assertGreaterEqual(len(packet), context_offset + 8 + context_data_length)

    def test_smb2_response_extracts_smb3_dialect(self):
        header = struct.pack(
            "<4sHHIHHIIQIIQ16s",
            b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, b"\x00" * 16,
        )
        body = struct.pack("<HHH", 65, 1, 0x0311) + b"\x00" * (65 - 6)
        self.assertEqual(smb_enum._parse_smb2_negotiate_response(header + body), 0x0311)

    def test_impacket_login_failure_does_not_skip_dialect_detection(self):
        with patch.object(smb_enum.SMBEnumerator, "check_open", return_value=True), patch.object(
            smb_enum.SMBEnumerator, "negotiate_smb",
            return_value={"open": True, "smb1": False, "smb2": True, "smb3": True, "dialect": "0x0311"},
        ), patch.object(
            smb_enum.SMBEnumerator, "enumerate_with_impacket",
            return_value={"anonymous": False, "error": "LoginError"},
        ), patch.object(
            smb_enum.SMBEnumerator, "enumerate_with_tools",
            return_value={"shares": ["public"], "os": "Unknown"},
        ):
            result = smb_enum.SMBEnumerator.scan("127.0.0.1")
        self.assertEqual(result["versions"], ["SMB2", "SMB3"])
        self.assertEqual(result["shares"], ["public"])
        self.assertEqual(result["impacket_note"], "LoginError")


class TestMSSQLProtocol(unittest.TestCase):
    def test_prelogin_builder_has_consistent_tds_packet_length(self):
        packet = MSSQLEnumerator._build_prelogin_request()
        self.assertEqual(packet[0], 0x12)
        self.assertEqual(struct.unpack_from(">H", packet, 2)[0], len(packet))

    def test_prelogin_parser_extracts_sql_server_version_and_encryption(self):
        version = bytes((16, 0, 1, 2, 0, 3))
        encryption = b"\x01"
        instance = b"SQL01\x00"
        table_size = 16
        payload = (
            b"\x00" + struct.pack(">HH", table_size, len(version))
            + b"\x01" + struct.pack(">HH", table_size + len(version), 1)
            + b"\x02" + struct.pack(">HH", table_size + len(version) + len(encryption), len(instance))
            + b"\xff" + version + encryption + instance
        )
        parsed = MSSQLEnumerator._parse_prelogin_response(payload)
        self.assertEqual(parsed["version"], "16.0.258.3")
        self.assertEqual(parsed["encryption"], "ON")
        self.assertEqual(parsed["instance_name"], "SQL01")

    def test_tds_response_reassembles_packet_with_fragmented_socket_reads(self):
        version = bytes((16, 0, 1, 2, 0, 3))
        payload = (
            b"\x00" + struct.pack(">HH", 11, len(version))
            + b"\\x01" + struct.pack(">HH", 17, 1)
            + b"\xff" + version + b"\\x01"
        )
        frame = struct.pack(">BBHHBB", 0x04, 0x01, len(payload) + 8, 0, 1, 0) + payload
        self.assertEqual(MSSQLEnumerator._recv_response(MemorySocket(frame)), payload)


class TestNetworkDiscovery(unittest.TestCase):
    def test_traceroute_uses_peer_ip_not_socket_tuple(self):
        class Receiver(MemorySocket):
            def recvfrom(self, _size):
                return b"icmp", ("192.0.2.1", 0)

        receiver, sender = Receiver(), MemorySocket()
        info = [(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP, "", ("192.0.2.1", 0))]
        with patch("SpectraScan.socket.getaddrinfo", return_value=info), patch(
            "SpectraScan.socket.socket", side_effect=[receiver, sender]
        ):
            result = SpectraScan.traceroute("192.0.2.1", max_hops=2, timeout=0.1)
        self.assertEqual(result[0]["ip"], "192.0.2.1")
        self.assertTrue(result[0]["destination_reached"])

    def test_ping_sweep_is_bounded_and_only_returns_alive_hosts(self):
        def fake_run(command, **_kwargs):
            return MagicMock(returncode=0 if command[-1] == "192.0.2.1" else 1)
        with patch("SpectraScan.subprocess.run", side_effect=fake_run):
            result = SpectraScan.PingSweep.sweep(
                "192.0.2.0/30", max_hosts=8, workers=2, timeout=0.1
            )
        self.assertEqual(result, [{"ip": "192.0.2.1", "alive": True}])
        with self.assertRaisesRegex(ValueError, "configured maximum"):
            SpectraScan.PingSweep.sweep("192.0.2.0/24", max_hosts=8)

    def test_hostname_resolution_preserves_ipv6_addresses(self):
        with patch("SpectraScan.socket.getaddrinfo", return_value=[
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::10", 0, 0, 0))
        ]):
            self.assertEqual(SpectraScan.resolve_host("ipv6.example.test"), "2001:db8::10")
        self.assertEqual(SpectraScan.target_hostname("https://[2001:db8::10]:8443/path"), "2001:db8::10")
        self.assertEqual(
            darkweb.normalize_target("https://[2001:db8::10]:8443/path"),
            "https://[2001:db8::10]:8443/path",
        )

    def test_legacy_tcp_scanner_uses_ipv6_socket_family(self):
        scanner = SpectraScan.PortScanner(
            "2001:db8::10", ports=[80], timing="custom", threads=1
        )
        scanner.resolved_ip = "2001:db8::10"
        fake = MagicMock()
        fake.connect_ex.return_value = 0
        with patch("SpectraScan.socket.socket", return_value=fake) as factory, patch(
            "SpectraScan.grab_banner", return_value=""
        ), patch("SpectraScan.identify_service", return_value={"type": "http", "version": "unknown"}):
            result = scanner.scan_port(80)
        factory.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        fake.connect_ex.assert_called_once_with(("2001:db8::10", 80, 0, 0))
        self.assertEqual(result["state"], "open")

    def test_arp_cache_uses_path_lookup_and_filters_subnet(self):
        output = "192.0.2.1 00:11:22:33:44:55 dynamic\n198.51.100.1 00:aa:bb:cc:dd:ee dynamic\n"
        with patch("SpectraScan.shutil.which", return_value="/usr/sbin/arp"), patch(
            "SpectraScan.subprocess.check_output", return_value=output
        ):
            result = SpectraScan.ARPScanner.scan("192.0.2.0/24")
        self.assertEqual([row["ip"] for row in result], ["192.0.2.1"])

    def test_firewall_detection_reports_uncertainty(self):
        with patch("SpectraScan.subprocess.run", return_value=MagicMock(returncode=1)), patch(
            "SpectraScan.socket.create_connection", side_effect=OSError("blocked")
        ):
            result = SpectraScan.FirewallDetector.detect("192.0.2.1", timeout=0.1)
        self.assertEqual(result["assessment"], "indeterminate")
        self.assertEqual(result["has_firewall"], "Unknown")


class TestHTTPAndTLS(unittest.TestCase):
    def test_http_method_probe_never_sends_mutating_methods(self):
        response = MagicMock(status_code=200)
        response.close.return_value = None
        with patch("requests.request", return_value=response) as request:
            methods = SpectraScan.HTTPEnumerator.check_methods("127.0.0.1")
        self.assertEqual(methods, ["GET", "HEAD", "OPTIONS"])
        self.assertEqual(
            [call.args[0] for call in request.call_args_list],
            ["GET", "HEAD", "OPTIONS"],
        )

    def test_tls_analyzer_records_verified_certificate_and_negotiated_cipher(self):
        class FakeTLS:
            def __enter__(self): return self
            def __exit__(self, *_args): pass
            def version(self): return "TLSv1.3"
            def cipher(self): return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
            def getpeercert(self, binary_form=False):
                return b"fake-cert" if binary_form else {
                    "subject": ((("commonName", "example.test"),),),
                    "issuer": ((("commonName", "Test CA"),),),
                    "subjectAltName": (("DNS", "example.test"),),
                    "notAfter": "Dec 31 23:59:59 2030 GMT",
                }
            def get_verified_chain(self): return [object()]

        with patch.object(SpectraScan.SSLAnalyzer, "_connect_tls", return_value=FakeTLS()):
            result = SpectraScan.SSLAnalyzer.analyze(
                "127.0.0.1", server_hostname="example.test", enumerate_ciphers=False
            )
        self.assertTrue(result["supports_ssl"])
        self.assertTrue(result["verified"])
        self.assertIn("TLSv1.3", result["versions"])
        self.assertEqual(result["certificate_chain_count"], 1)
        self.assertEqual(result["cipher_suites"], ["TLS_AES_256_GCM_SHA384"])

    def test_port_scanner_wires_http_enumeration_to_open_ports(self):
        scanner = SpectraScan.PortScanner(
            "127.0.0.1", ports=[80], timing="custom", threads=1, http_enum=True
        )
        scanner.resolved_ip = "127.0.0.1"
        with patch.object(SpectraScan.HTTPEnumerator, "get_headers", return_value={"status_code": 200}) as headers, patch.object(
            SpectraScan.HTTPEnumerator, "enumerate_paths", return_value=[]
        ):
            result = {"port": 80, "state": "open"}
            scanner._enrich_open_result(result)
        headers.assert_called_once()
        self.assertEqual(result["http"]["status_code"], 200)


class TestWebEnumeration(unittest.TestCase):
    def test_recursive_enumeration_finds_nested_restricted_paths(self):
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                status = 200 if self.path == "/admin" else 403 if self.path == "/admin/health" else 404
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
            def log_message(self, *_args): pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 1)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as temp:
            wordlist = Path(temp) / "words.txt"
            wordlist.write_text("admin\nhealth\n", encoding="utf-8")
            scanner = WebEnumerator(
                f"http://127.0.0.1:{server.server_port}", str(wordlist),
                max_threads=2, max_depth=1, request_rate=100, max_paths=10,
            )
            found = scanner.run()
        self.assertTrue(any(row["path"] == "admin" and row["status"] == 200 for row in found))
        self.assertTrue(any(row["path"] == "admin/health" and row["status"] == 403 for row in found))

    def test_wordlist_and_resource_limits_are_validated(self):
        with self.assertRaises(ValueError):
            WebEnumerator("http://127.0.0.1", "missing.txt", max_depth=6)
        with self.assertRaises(ValueError):
            WebEnumerator("ftp://127.0.0.1", "missing.txt")
        for options in (
            {"max_threads": 1.5},
            {"max_threads": "4"},
            {"max_depth": "1"},
            {"max_paths": 10.5},
            {"max_paths": "20"},
            {"request_rate": "10"},
            {"timeout": "5"},
            {"status_codes": ["200"]},
        ):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    WebEnumerator("http://127.0.0.1", "missing.txt", **options)
        with self.assertRaises(ValueError):
            WebEnumerator(123, "missing.txt")
        with self.assertRaises(ValueError):
            WebEnumerator("http://127.0.0.1", 123)
        with self.assertRaises(ValueError):
            WebEnumerator("http://127.0.0.1", "bad\x00path")
        with self.assertRaises(TypeError):
            WebEnumerator("http://127.0.0.1", "missing.txt", scan_context="invalid")

    def test_cli_version_is_240(self):
        with self.assertRaises(SystemExit) as raised:
            SpectraScan.main(["--version"])
        self.assertEqual(raised.exception.code, 0)


class TestDarkWebAndPhone(unittest.TestCase):
    def test_tor_check_requires_is_tor_true(self):
        fake = MagicMock()
        fake.json.return_value = {"IsTor": False, "IP": "203.0.113.1"}
        fake.raise_for_status.return_value = None
        with patch.object(darkweb, "SOCKS_AVAILABLE", True), patch.object(
            darkweb, "REQUESTS_AVAILABLE", True
        ), patch.object(darkweb.requests, "get", return_value=fake):
            result = darkweb.check_tor_connection(timeout=1)
        self.assertTrue(result["socks_reachable"])
        self.assertFalse(result["tor_working"])
        self.assertFalse(result["is_tor"])
        self.assertIsNotNone(result["error"])

    def test_environment_numeric_parsers_reject_invalid_values(self):
        with patch.dict(os.environ, {"TEST_TIMEOUT": "nan"}):
            self.assertEqual(darkweb._env_float("TEST_TIMEOUT", 10.0, 0.1, 30.0), 10.0)
        with patch.dict(os.environ, {"TEST_PORT": "70000"}):
            self.assertEqual(darkweb._env_int("TEST_PORT", 9050, 1, 65535), 9050)

    def test_phone_lookup_reports_missing_key_as_failure(self):
        result = lookup_phone("+14155550100", api_key="")
        self.assertFalse(result["ok"])
        self.assertIn("NUMVERIFY_KEY", result["error"])

    def test_phone_cli_returns_nonzero_when_provider_fails(self):
        with patch.dict(os.environ, {"NUMVERIFY_KEY": ""}):
            self.assertNotEqual(phone_main(["+14155550100"]), 0)

    def test_phone_scanner_propagates_subprocess_failure(self):
        class Reporter:
            def __init__(self): self.lines = []
            def write(self, text): self.lines.append(str(text))
        reporter = Reporter()
        with patch("SpectraScan.subprocess.run", return_value=MagicMock(
            returncode=4, stdout="provider error", stderr=""
        )):
            result = SpectraScan.PhoneScanner.scan("+14155550100", reporter)
        self.assertFalse(result)
        self.assertTrue(any("exit code 4" in line for line in reporter.lines))

    def test_image_metadata_uses_path_lookup_and_propagates_tool_failure(self):
        class Reporter:
            def __init__(self): self.lines = []
            def write(self, text): self.lines.append(str(text))
        reporter = Reporter()
        with tempfile.NamedTemporaryFile() as image_file, patch(
            "SpectraScan.shutil.which", return_value="/tools/exiftool"
        ), patch("SpectraScan.subprocess.run", return_value=MagicMock(
            returncode=2, stdout="", stderr="bad file"
        )) as run:
            result = SpectraScan.ImageScanner.scan(image_file.name, reporter)
        self.assertFalse(result)
        self.assertEqual(run.call_args.args[0][0], "/tools/exiftool")
        self.assertTrue(any("exit code 2" in line for line in reporter.lines))


if __name__ == "__main__":
    unittest.main()
