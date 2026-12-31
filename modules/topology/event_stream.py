"""Small authenticated Server-Sent Events hub for live discovery workbenches."""
from __future__ import annotations

import json
import queue
from collections import deque
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping, Optional


MAX_EVENT_BYTES = 1 * 1024 * 1024


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


class DiscoveryEventHub:
    """Fan out bounded discovery events to connected local workbench clients."""
    def __init__(self, *, queue_size: int = 256):
        if isinstance(queue_size, bool) or not isinstance(queue_size, int) or not 8 <= queue_size <= 8192:
            raise ValueError("queue_size must be between 8 and 8192")
        self.queue_size = queue_size
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[tuple[str, dict[str, Any]]]] = set()
        self._history: deque[tuple[str, dict[str, Any]]] = deque(maxlen=queue_size)
        self._closed = False

    def subscribe(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        channel: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(self.queue_size)
        with self._lock:
            if self._closed:
                raise RuntimeError("event hub is closed")
            self._subscribers.add(channel)
            for event in self._history:
                try:
                    channel.put_nowait(event)
                except queue.Full:
                    break
        return channel

    def unsubscribe(self, channel: queue.Queue) -> None:
        with self._lock:
            self._subscribers.discard(channel)

    @staticmethod
    def _terminate_channel(channel: queue.Queue, status: str) -> None:
        terminal = ("complete", {"status": status})
        try:
            channel.put_nowait(terminal)
            return
        except queue.Full:
            pass
        # A full queue must not leave its SSE handler alive forever. Discard
        # one stale event to guarantee delivery of the terminal notification.
        try:
            channel.get_nowait()
        except queue.Empty:
            pass
        try:
            channel.put_nowait(terminal)
        except queue.Full:
            pass

    def publish(self, event: str, data: Mapping[str, Any]) -> None:
        if event not in {"progress", "asset", "traffic", "complete", "error"}:
            raise ValueError("unsupported discovery event type")
        if not isinstance(data, Mapping):
            raise ValueError("event data must be an object")
        encoded = json.dumps(dict(data), allow_nan=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_EVENT_BYTES:
            raise ValueError(f"discovery event exceeds the {MAX_EVENT_BYTES}-byte limit")
        payload = json.loads(encoded)
        with self._lock:
            if self._closed:
                raise RuntimeError("event hub is closed")
            self._history.append((event, payload))
            subscribers = tuple(self._subscribers)
        for channel in subscribers:
            try:
                channel.put_nowait((event, payload))
            except queue.Full:
                # A slow browser must not block the scanner or leak an SSE
                # handler after it has been removed from the subscriber set.
                with self._lock:
                    self._subscribers.discard(channel)
                self._terminate_channel(channel, "slow_consumer")

    def close(self) -> None:
        with self._lock:
            self._closed = True
            channels = tuple(self._subscribers)
            self._subscribers.clear()
        for channel in channels:
            self._terminate_channel(channel, "closed")


class DiscoveryEventServer:
    """Authenticated SSE endpoint restricted to loopback until HTTPS is implemented."""
    def __init__(self, hub: DiscoveryEventHub, *, host: str = "127.0.0.1",
                 port: int = 8765, token: Optional[str] = None):
        import ipaddress
        if not isinstance(hub, DiscoveryEventHub):
            raise TypeError("hub must be a DiscoveryEventHub")
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("event server host must be an IP address") from exc
        if token is not None and (not isinstance(token, str) or len(token) < 24):
            raise ValueError("event server token must contain at least 24 characters")
        if not address.is_loopback:
            raise ValueError("event streams are restricted to loopback addresses until HTTPS transport is implemented")
        if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
            raise ValueError("port must be between 0 and 65535")
        # Loopback endpoints also need authentication: otherwise a hostile
        # web page can read a local user's discovery stream through Origin:null.
        token = token or secrets.token_urlsafe(32)
        self.hub, self.host, self.port, self.token = hub, host, port, token
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> str:
        if self._server is not None:
            raise RuntimeError("event server is already running")
        hub, token = self.hub, self.token

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, _format: str, *_args: Any) -> None:
                return
            def do_GET(self) -> None:
                from urllib.parse import parse_qs, urlsplit
                import ipaddress
                parsed = urlsplit(self.path)
                if parsed.path != "/events":
                    self.send_error(404)
                    return
                supplied = parse_qs(parsed.query).get("token", [""])[0]
                origin = self.headers.get("Origin", "")
                allowed_origin = origin == "null"
                if origin and not allowed_origin:
                    origin_parts = urlsplit(origin)
                    origin_host = origin_parts.hostname
                    if origin_parts.scheme == "http" and origin_host:
                        if origin_host == "localhost":
                            allowed_origin = True
                        else:
                            try:
                                allowed_origin = ipaddress.ip_address(origin_host).is_loopback
                            except ValueError:
                                allowed_origin = False
                if origin and not allowed_origin:
                    self.send_error(403)
                    return
                if not secrets.compare_digest(supplied, token):
                    self.send_error(403)
                    return
                channel = hub.subscribe()
                # SSE responses are close-delimited; close the HTTP/1.1
                # connection after the terminal event so clients can finish.
                self.close_connection = True
                self.send_response(200)
                if origin and allowed_origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("Connection", "close")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Vary", "Origin")
                self.end_headers()
                try:
                    self.wfile.write(b": SpectraScan discovery stream\n\n")
                    self.wfile.flush()
                    while True:
                        event = None
                        try:
                            event, data = channel.get(timeout=15)
                            body = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
                            self.wfile.write(f"event: {event}\ndata: {body}\n\n".encode("utf-8"))
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        if event == "complete":
                            break
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    hub.unsubscribe(channel)

        server_type = _IPv6ThreadingHTTPServer if ":" in self.host else ThreadingHTTPServer
        self._server = server_type((self.host, self.port), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        name="spectrascan-discovery-sse", daemon=True)
        self._thread.start()
        bound_port = self._server.server_address[1]
        from urllib.parse import urlencode
        display_host = f"[{self.host}]" if ":" in self.host else self.host
        suffix = "?" + urlencode({"token": self.token})
        return f"http://{display_host}:{bound_port}/events{suffix}"

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


__all__ = ["DiscoveryEventHub", "DiscoveryEventServer"]
