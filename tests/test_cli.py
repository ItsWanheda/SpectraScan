"""CLI integration tests for selected ports, output files, and strict parsing."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "SpectraScan.py"


class TestCliIntegration(unittest.TestCase):
    def _listener(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(0.2)
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.sendall(b"test-service\r\n")
                        conn.settimeout(0.1)
                        try:
                            conn.recv(1024)
                        except OSError:
                            pass
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(stop.set)
        self.addCleanup(server.close)
        self.addCleanup(thread.join, 1)
        return port

    def _run(self, *args, cwd):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            cwd=cwd, env=env, text=True, capture_output=True, timeout=30,
        )

    def test_selected_port_is_scanned_and_report_written(self):
        port = self._listener()
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "scan.json"
            result = self._run(
                "-t", "127.0.0.1", "-p", str(port), "--scan-type", "tcp",
                "--threads", "2", "--timeout", "0.3", "-o", output, cwd=temp,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            self.assertTrue(output.exists())
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual([item["port"] for item in report["open_ports"]], [port])
            self.assertEqual(report["scan_type"], "tcp")

    def test_invalid_osint_timeout_is_rejected_before_network_access(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._run(
                "-d", "example.test", "--osint-timeout", "0", cwd=temp,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--osint-timeout", result.stderr)

    def test_osint_timeout_is_rejected_for_port_scan_targets(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._run(
                "-t", "127.0.0.1", "--osint-timeout", "5", cwd=temp,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--osint-timeout requires", result.stderr)

    def test_unknown_argument_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._run("-t", "127.0.0.1", "--not-a-real-option", cwd=temp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unrecognized arguments", result.stderr)

    def test_html_extension_selects_html_without_format_flag(self):
        port = self._listener()
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "scan.html"
            result = self._run(
                "-t", "127.0.0.1", "-p", str(port), "--threads", "2",
                "--timeout", "0.3", "-o", output, cwd=temp,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            self.assertTrue(output.read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html>"))

    def test_existing_report_is_protected_without_overwrite_flag(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "existing.json"
            output.write_text('{"do_not_replace": true}', encoding="utf-8")
            result = self._run("-t", "127.0.0.1", "-o", output, cwd=temp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("already exists", result.stderr.lower())
            self.assertEqual(
                json.loads(output.read_text(encoding="utf-8")),
                {"do_not_replace": True},
            )

    def test_json_config_supplies_scan_options(self):
        port = self._listener()
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "scan.json"
            output = Path(temp) / "configured.json"
            config.write_text(json.dumps({
                "ports": str(port),
                "threads": 2,
                "scan_timeout": 10,
                "timeout": 0.3,
                "scan_type": "tcp",
            }), encoding="utf-8")
            result = self._run(
                "--config", config, "-t", "127.0.0.1", "-o", output, cwd=temp,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual([item["port"] for item in report["open_ports"]], [port])

    def test_malformed_json_config_is_rejected_before_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "broken.json"
            config.write_text('{"threads": NaN}', encoding="utf-8")
            result = self._run(
                "--config", config, "-t", "127.0.0.1", cwd=temp,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid scan configuration", result.stderr.lower())

    def test_severity_filter_requires_an_export_path(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._run(
                "-t", "127.0.0.1", "--severity", "HIGH", cwd=temp,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--severity requires --output", result.stderr)

    def test_invalid_port_range_is_rejected_before_network_access(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self._run("-t", "127.0.0.1", "-p", "0,70000", cwd=temp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid --ports", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
