"""Loopback integration tests for real protocol I/O, deadlines and cleanup.

All listeners bind to 127.0.0.1; these tests never touch external systems.
"""
from __future__ import annotations

import socket
import threading
import time
import unittest

from modules.redis_enum import RedisEnumerator
from modules.rtsp_enum import RTSPEnumerator


def _loopback_server(handler):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(2.0)
    port = listener.getsockname()[1]
    failures = []

    def serve():
        try:
            handler(listener)
        except Exception as exc:  # surfaced in the test thread
            failures.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread, failures


def _read_redis_command(connection):
    stream = connection.makefile("rb")
    header = stream.readline()
    if not header:
        return None
    if not header.startswith(b"*") or not header.endswith(b"\r\n"):
        raise ValueError("invalid RESP array")
    count = int(header[1:-2])
    args = []
    for _ in range(count):
        size_line = stream.readline()
        if not size_line.startswith(b"$") or not size_line.endswith(b"\r\n"):
            raise ValueError("invalid RESP bulk header")
        size = int(size_line[1:-2])
        value = stream.read(size + 2)
        if len(value) != size + 2 or not value.endswith(b"\r\n"):
            raise ValueError("truncated RESP argument")
        args.append(value[:-2].decode("utf-8"))
    return args


class TestProtocolLoopbackIntegration(unittest.TestCase):
    def test_redis_scan_speaks_resp_and_closes_connections(self):
        commands = []
        active = []
        info = b"# Server\r\nredis_version:7.2.4\r\n"

        def handler(listener):
            for _ in range(4):
                connection, _ = listener.accept()
                with connection:
                    command = _read_redis_command(connection)
                    if command is None:
                        continue
                    active.append(connection.fileno())
                    commands.append(command)
                    if command == ["PING"]:
                        connection.sendall(b"+PONG\r\n")
                    elif command == ["INFO", "server"]:
                        connection.sendall(b"$" + str(len(info)).encode() + b"\r\n" + info + b"\r\n")
                    elif command == ["DBSIZE"]:
                        connection.sendall(b":3\r\n")
                    else:
                        connection.sendall(b"-ERR unexpected command\r\n")

        port, thread, failures = _loopback_server(handler)
        result = RedisEnumerator.scan("127.0.0.1", port=port)
        thread.join(timeout=2)

        self.assertFalse(thread.is_alive(), "Redis test server did not shut down")
        self.assertEqual(failures, [])
        self.assertTrue(result["open"])
        self.assertEqual(result["ping_response"], "PONG")
        self.assertEqual(result["version"], "7.2.4")
        self.assertEqual(result["db_size"], "3")
        self.assertEqual(commands, [["PING"], ["INFO", "server"], ["DBSIZE"]])
        self.assertEqual(len(active), 3)

    def test_rtsp_describe_parses_real_loopback_response(self):
        requests = []
        body = b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\nm=video 5004 RTP/AVP 96\r\n"

        def handler(listener):
            connection, _ = listener.accept()
            with connection:
                requests.append(connection.recv(4096))
                headers = (
                    b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: loopback-rtsp\r\n"
                    + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
                )
                connection.sendall(headers + body)

        port, thread, failures = _loopback_server(handler)
        result = RTSPEnumerator.describe("127.0.0.1", port=port, timeout=1.0)
        thread.join(timeout=2)

        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertIn(b"DESCRIBE rtsp://127.0.0.1:", requests[0])
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["server"], "loopback-rtsp")
        self.assertEqual(result["streams"][0]["type"], "video")
        self.assertEqual(result["streams"][0]["port"], 5004)

    def test_rtsp_timeout_is_bounded_and_connection_is_closed(self):
        peer_closed = []

        def handler(listener):
            connection, _ = listener.accept()
            with connection:
                connection.recv(4096)
                time.sleep(0.2)
                connection.settimeout(1.0)
                peer_closed.append(connection.recv(1) == b"")

        port, thread, failures = _loopback_server(handler)
        started = time.monotonic()
        result = RTSPEnumerator.describe("127.0.0.1", port=port, timeout=0.05)
        elapsed = time.monotonic() - started
        thread.join(timeout=2)

        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertLess(elapsed, 0.5)
        self.assertIn(result.get("error"), {"TimeoutError", "OSError"})
        self.assertEqual(peer_closed, [True])

    def test_rtsp_interrupted_content_length_is_rejected(self):
        def handler(listener):
            connection, _ = listener.accept()
            with connection:
                connection.recv(4096)
                connection.sendall(
                    b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 80\r\n\r\nv=0\r\n"
                )

        port, thread, failures = _loopback_server(handler)
        result = RTSPEnumerator.describe("127.0.0.1", port=port, timeout=1.0)
        thread.join(timeout=2)

        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(result.get("error"), "ValueError")
        self.assertFalse(result.get("open", False))


if __name__ == "__main__":
    unittest.main()
