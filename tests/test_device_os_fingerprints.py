"""Conservative OS fingerprint tests."""
import pytest

from modules.topology.device_fingerprints import classify_os_fingerprint


def test_os_fingerprint_requires_multiple_signals() -> None:
    family, confidence, evidence = classify_os_fingerprint(ttl=60)
    assert family == "unknown"
    assert confidence > 0
    assert evidence


def test_os_fingerprint_combines_independent_linux_signals() -> None:
    family, confidence, evidence = classify_os_fingerprint(
        ttl=60, tcp_window=29200, service_banners=("OpenSSH_9.0 Ubuntu",),
    )
    assert family == "linux_unix"
    assert confidence >= 0.48
    assert len(evidence) >= 2


def test_os_fingerprint_combines_windows_signals() -> None:
    family, _, _ = classify_os_fingerprint(
        ttl=120, tcp_window=64240, service_banners=("Microsoft-IIS/10.0",),
    )
    assert family == "windows"


@pytest.mark.parametrize("kwargs", [
    {"ttl": 0},
    {"ttl": True},
    {"tcp_window": -1},
    {"tcp_window": 0x100000000},
    {"tcp_options": "not-an-array"},
])
def test_os_fingerprint_rejects_invalid_input(kwargs) -> None:
    with pytest.raises(ValueError):
        classify_os_fingerprint(**kwargs)
