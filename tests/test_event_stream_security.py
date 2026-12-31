"""Security regression tests for the local discovery event stream."""
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

import pytest

from modules.topology.event_stream import DiscoveryEventHub, DiscoveryEventServer


def _server():
    server = DiscoveryEventServer(DiscoveryEventHub(), host="127.0.0.1", port=0)
    url = server.start()
    return server, url


def test_loopback_event_stream_requires_generated_token_and_supports_local_file_origin():
    server, url = _server()
    try:
        parsed = urlsplit(url)
        token = parse_qs(parsed.query)["token"][0]
        assert len(token) >= 24
        server.hub.publish("complete", {"status": "closed"})
        request = Request(url, headers={"Origin": "null"})
        with urlopen(request, timeout=3) as response:
            body = response.read()
            assert response.headers["Access-Control-Allow-Origin"] == "null"
        assert b"event: complete" in body
        assert b'"status":"closed"' in body
    finally:
        server.close()


def test_event_stream_rejects_untrusted_browser_origins():
    server, url = _server()
    try:
        request = Request(url, headers={"Origin": "https://attacker.example"})
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=3)
        assert error.value.code == 403
    finally:
        server.close()


def test_event_stream_rejects_missing_or_invalid_bearer_token():
    server, url = _server()
    try:
        parsed = urlsplit(url)
        invalid_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                  urlencode({"token": "x" * 32}), parsed.fragment))
        with pytest.raises(HTTPError) as error:
            urlopen(invalid_url, timeout=3)
        assert error.value.code == 403
    finally:
        server.close()


def test_event_hub_rejects_oversized_event_payloads():
    from modules.topology.event_stream import MAX_EVENT_BYTES

    hub = DiscoveryEventHub()
    with pytest.raises(ValueError, match="byte limit"):
        hub.publish("asset", {"blob": "x" * MAX_EVENT_BYTES})


def test_event_hub_terminates_slow_subscribers_when_queue_fills():
    hub = DiscoveryEventHub(queue_size=8)
    channel = hub.subscribe()
    for index in range(9):
        hub.publish("progress", {"index": index})
    events = [channel.get_nowait()[0] for _ in range(channel.qsize())]
    assert events[-1] == "complete"
    assert "progress" in events


def test_event_hub_close_delivers_terminal_event_even_when_queue_is_full():
    hub = DiscoveryEventHub(queue_size=8)
    channel = hub.subscribe()
    for index in range(8):
        hub.publish("progress", {"index": index})
    hub.close()
    events = [channel.get_nowait()[0] for _ in range(channel.qsize())]
    assert events[-1] == "complete"
    with pytest.raises(RuntimeError, match="closed"):
        hub.publish("progress", {"index": 9})


def test_event_stream_encodes_custom_tokens_in_url():
    token = "token+with/slash=" * 3
    hub = DiscoveryEventHub()
    server = DiscoveryEventServer(hub, token=token, port=0)
    try:
        url = server.start()
        assert parse_qs(urlsplit(url).query)["token"][0] == token
        hub.publish("complete", {"status": "closed"})
        request = Request(url, headers={"Origin": "null"})
        with urlopen(request, timeout=3) as response:
            assert b"event: complete" in response.read()
    finally:
        server.close()


def test_ipv6_loopback_event_stream_uses_bracketed_address():
    server = DiscoveryEventServer(DiscoveryEventHub(), host="::1", port=0)
    try:
        try:
            url = server.start()
        except OSError as error:
            pytest.skip(f"IPv6 loopback is unavailable: {error}")
        assert url.startswith("http://[::1]:")
    finally:
        server.close()


def test_non_loopback_event_stream_is_rejected_without_tls():
    hub = DiscoveryEventHub()
    with pytest.raises(ValueError, match="loopback"):
        DiscoveryEventServer(hub, host="192.0.2.10")
    with pytest.raises(ValueError, match="loopback"):
        DiscoveryEventServer(hub, host="192.0.2.10", token="t" * 32)
    with pytest.raises(ValueError, match="loopback"):
        DiscoveryEventServer(hub, host="0.0.0.0", token="t" * 32)
