"""Regression tests for controlled scan orchestration primitives."""
from __future__ import annotations

import asyncio
import time

import pytest

from modules.topology.scan_engine import (
    AdaptiveConcurrency, AgentAuthenticator, AgentRegistration, CancellationToken,
    CheckpointStore, IdentityCandidate, PROFILES, RateLimiter, RecurringSchedule,
    ScanCancelled, ScanProfile, RecurringSnapshotCollector, PersistentScheduleState,
    PersistentRecurringSnapshotCollector, correlate_identities, run_bounded, validate_scope,
)


def test_profiles_are_validated_and_round_trip() -> None:
    assert ScanProfile.from_dict(PROFILES["quiet"].to_dict()) == PROFILES["quiet"]
    with pytest.raises(ValueError):
        ScanProfile(max_concurrency=0)
    with pytest.raises(ValueError):
        ScanProfile(ports=(0,))


def test_scope_is_explicit_and_bounded() -> None:
    assert validate_scope(["192.0.2.1/32"]) == ("192.0.2.1/32",)
    with pytest.raises(ValueError):
        validate_scope([])
    with pytest.raises(ValueError):
        validate_scope(["10.0.0.0/8"], max_targets=4096)


def test_adaptive_concurrency_reacts_to_pressure() -> None:
    controller = AdaptiveConcurrency(4, 64, 32)
    assert controller.observe(latency_seconds=3.0, failures=4, completed=10) == 16
    assert controller.observe(latency_seconds=0.1, failures=0, completed=10) == 18


def test_rate_limiter_reserves_future_tokens() -> None:
    now = [10.0]
    limiter = RateLimiter(2.0, 1, clock=lambda: now[0])
    assert limiter.delay() == 0.0
    assert limiter.delay() == pytest.approx(0.5)
    assert limiter.delay() == pytest.approx(1.0)
    now[0] += 0.5
    assert limiter.delay() == pytest.approx(1.0)


def test_identity_correlation_requires_strong_non_conflicting_evidence() -> None:
    candidates = [
        IdentityCandidate("192.0.2.1", mac_address="aa:bb:cc:dd:ee:ff", machine_id="host-a"),
        IdentityCandidate("192.0.2.2", mac_address="AA:BB:CC:DD:EE:FF", machine_id="host-a"),
        IdentityCandidate("192.0.2.3", mac_address="aa:bb:cc:dd:ee:ff", machine_id="host-b"),
        IdentityCandidate("192.0.2.4", hostname="same-name.example"),
    ]
    matches = correlate_identities(candidates)
    assert len(matches) == 1
    assert matches[0].reasons == ("mac_address", "machine_id")


def test_agent_authentication_enforces_scope_expiry_and_replay() -> None:
    clock = [1000.0]
    auth = AgentAuthenticator(clock=lambda: clock[0])
    auth.register(AgentRegistration("edge-1", ("192.0.2.0/24",), ("tcp-connect",),
                                    b"x" * 32, 2000.0))
    assert auth.authorize_scope("edge-1", ("192.0.2.0/28",)) == ("192.0.2.0/28",)
    with pytest.raises(PermissionError):
        auth.authorize_scope("edge-1", ("192.0.3.0/24",))
    payload = {"status": "complete"}
    signature = auth.sign("edge-1", 1000, "n" * 24, payload)
    assert auth.verify("edge-1", 1000, "n" * 24, payload, signature)
    assert not auth.verify("edge-1", 1000, "n" * 24, payload, signature)
    clock[0] = 2001.0
    assert not auth.verify("edge-1", 1000, "another-nonce-123", payload, signature)


def test_agent_authentication_rejects_exact_expiry_and_rechecks_under_lock() -> None:
    clock = [999.0]
    auth = AgentAuthenticator(clock=lambda: clock[0])
    auth.register(AgentRegistration("edge-expiry", ("192.0.2.0/24",), ("tcp-connect",),
                                    b"e" * 32, 1000.0))
    payload = {"status": "complete"}
    signature = auth.sign("edge-expiry", 999, "expiry-boundary-nonce", payload)
    clock[0] = 1000.0
    assert not auth.verify("edge-expiry", 999, "expiry-boundary-nonce", payload, signature)

    # Expiry can occur after the initial check but before the nonce is committed.
    clock_values = iter((999.0, 1000.0))
    auth._clock = lambda: next(clock_values)
    signature = auth.sign("edge-expiry", 999, "expiry-race-check-123", payload)
    assert not auth.verify("edge-expiry", 999, "expiry-race-check-123", payload, signature)


def test_agent_authentication_replay_cache_never_evicts_live_nonces() -> None:
    clock = [1000.0]
    auth = AgentAuthenticator(clock=lambda: clock[0])
    auth.register(AgentRegistration("edge-cache", ("192.0.2.0/24",), ("tcp-connect",),
                                    b"r" * 32, 5000.0))
    payload = {"status": "complete"}
    first_nonce = "nonce-" + "0" * 16
    first_signature = auth.sign("edge-cache", 1000, first_nonce, payload)
    assert auth.verify("edge-cache", 1000, first_nonce, payload, first_signature)

    # Fill the bounded cache. Live entries must never be randomly evicted to
    # make room, otherwise a still-valid signed message becomes replayable.
    for index in range(1, 10000):
        nonce = f"{index:016x}"
        signature = auth.sign("edge-cache", 1000, nonce, payload)
        assert auth.verify("edge-cache", 1000, nonce, payload, signature)
    assert not auth.verify("edge-cache", 1000, first_nonce, payload, first_signature)
    blocked_nonce = "nonce-" + "1" * 16
    blocked_signature = auth.sign("edge-cache", 1000, blocked_nonce, payload)
    assert not auth.verify("edge-cache", 1000, blocked_nonce, payload, blocked_signature)

    # Once the signed timestamp is outside the acceptance window, old entries
    # can be safely pruned and new messages can be accepted.
    clock[0] = 1061.0
    fresh_nonce = "nonce-" + "2" * 16
    fresh_signature = auth.sign("edge-cache", 1061, fresh_nonce, payload)
    assert auth.verify("edge-cache", 1061, fresh_nonce, payload, fresh_signature)


def test_agent_authentication_replay_check_is_atomic() -> None:
    from concurrent.futures import ThreadPoolExecutor

    auth = AgentAuthenticator()
    auth.register(AgentRegistration("edge-race", ("192.0.2.0/24",), ("tcp-connect",),
                                    b"c" * 32, time.time() + 3600))
    timestamp = int(time.time())
    nonce = "concurrent-replay-nonce"
    payload = {"status": "complete"}
    signature = auth.sign("edge-race", timestamp, nonce, payload)
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(
            lambda _: auth.verify("edge-race", timestamp, nonce, payload, signature),
            range(12),
        ))
    assert results.count(True) == 1


def test_recurring_schedule_skips_missed_intervals() -> None:
    schedule = RecurringSchedule(60, next_run_at=100.0)
    assert not schedule.due(99.0)
    assert schedule.due(100.0)
    assert schedule.advance(251.0) == 280.0


def test_persistent_schedule_state_survives_restart(tmp_path) -> None:
    state = PersistentScheduleState(tmp_path / "schedule.json")
    schedule = RecurringSchedule(120, next_run_at=5000.0)
    state.save(schedule)
    recovered = state.load(120)
    assert recovered.interval_seconds == 120
    assert recovered.next_run_at == 5000.0
    with pytest.raises(ValueError):
        state.load(60)


def test_persistent_recurring_collector_archives_and_releases_lock(tmp_path) -> None:
    from modules.topology.history import SnapshotStore
    from modules.topology.models import NetworkGraph
    async def scenario() -> None:
        token = CancellationToken()
        schedule = RecurringSchedule(60, next_run_at=0.0)
        state = PersistentScheduleState(tmp_path / "schedule.json")
        store = SnapshotStore(tmp_path / "history")
        async def collect():
            token.cancel("one snapshot is enough for the test")
            return NetworkGraph("scheduled-fixture")
        collector = PersistentRecurringSnapshotCollector(store, state, schedule, collect)
        paths = await collector.run_forever(token)
        assert len(paths) == 1
        assert store.list() == ("scheduled-fixture",)
        assert not state.path.with_suffix(".json.lock").exists()
        assert state.load(60).next_run_at > 0
    asyncio.run(scenario())


def test_persistent_collector_recovers_dead_process_lock(tmp_path) -> None:
    from modules.topology.history import SnapshotStore
    async def scenario() -> None:
        state = PersistentScheduleState(tmp_path / "restart.json")
        lock = state.path.with_suffix(state.path.suffix + ".lock")
        lock.write_text("2147483647", encoding="ascii")
        token = CancellationToken()
        token.cancel("stop before first scheduled run")
        collector = PersistentRecurringSnapshotCollector(
            SnapshotStore(tmp_path / "restart-history"), state,
            RecurringSchedule(60), lambda: None)
        assert await collector.run_forever(token) == ()
        assert not lock.exists()
    asyncio.run(scenario())


def test_single_address_scope_is_scanned_and_checkpointed(tmp_path) -> None:
    async def scenario() -> None:
        profile = ScanProfile("single", (80,), 0.5, 1, 1, 100.0, 1, 1, 5.0, False)
        store = CheckpointStore(tmp_path / "single.json")
        seen = []
        async def probe(address):
            seen.append(address)
            return {"address": address}
        result = await run_bounded(("192.0.2.7/32",), probe,
                                   profile=profile, checkpoint_store=store)
        assert result == ({"address": "192.0.2.7"},)
        assert seen == ["192.0.2.7"]
        assert store.load().completed_targets == ("192.0.2.7",)
    asyncio.run(scenario())


def test_run_bounded_checkpoints_and_resumes(tmp_path) -> None:
    async def scenario() -> None:
        profile = ScanProfile("test", (80,), 0.5, 4, 2, 1000.0, 4, 16, 5.0, False)
        store = CheckpointStore(tmp_path / "scan.json")
        calls = []

        async def probe(address: str) -> dict[str, str]:
            calls.append(address)
            return {"address": address}

        first = await run_bounded(("192.0.2.0/30",), probe, profile=profile,
                                  checkpoint_store=store)
        assert len(first) == 2
        checkpoint = store.load()
        assert len(checkpoint.completed_targets) == 2
        second = await run_bounded(("192.0.2.0/30",), probe, profile=profile,
                                   checkpoint_store=store, resume=checkpoint)
        assert second == first
        assert len(calls) == 2

    asyncio.run(scenario())


def test_run_bounded_observes_cancellation_and_persists_progress(tmp_path) -> None:
    async def scenario() -> None:
        profile = ScanProfile("cancel-test", (80,), 1.0, 2, 1, 1000.0, 2, 8, 5.0, False)
        store = CheckpointStore(tmp_path / "cancel.json")
        token = CancellationToken()

        async def probe(address: str) -> dict[str, str]:
            await asyncio.sleep(0.05)
            token.cancel("operator stop")
            return {"address": address}

        with pytest.raises(ScanCancelled):
            await run_bounded(("192.0.2.0/29",), probe, profile=profile,
                              cancellation=token, checkpoint_store=store)
        checkpoint = store.load()
        assert checkpoint.scope == ("192.0.2.0/29",)
        assert checkpoint.completed_targets

    asyncio.run(scenario())
