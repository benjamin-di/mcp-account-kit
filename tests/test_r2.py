from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_account_kit.r2 import R2ActionGuard, R2Error


def test_r2_off_by_default_and_freeze(tmp_path: Path) -> None:
    guard_off = R2ActionGuard(tmp_path, max_daily=0)
    with pytest.raises(R2Error) as exc:
        guard_off.prepare(person_id="p1", args={"item": "a"}, preview={"total": 10})
    assert exc.value.code == "over_cap"

    guard_frozen = R2ActionGuard(tmp_path, max_daily=5, frozen=True)
    with pytest.raises(R2Error) as exc2:
        guard_frozen.prepare(person_id="p1", args={"item": "a"}, preview={"total": 10})
    assert exc2.value.code == "frozen"


def test_r2_prepare_commit_idempotent_replay_and_person_isolation(tmp_path: Path) -> None:
    now = [1000.0]
    guard = R2ActionGuard(tmp_path, max_daily=2, ttl_seconds=600, clock=lambda: now[0])
    prep = guard.prepare(person_id="p1", args={"item": "x", "qty": 1}, preview={"item": "x", "total": 25})
    assert prep.confirm_token

    # Wrong person cannot commit
    with pytest.raises(R2Error) as wrong_person:
        guard.commit(person_id="p2", confirm_token=prep.confirm_token, submit=lambda _p: {"order_id": "o1"})
    assert wrong_person.value.code == "invalid_token"

    calls = [0]

    def _submit(preview: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        return {"order_id": "ord-1", "item": preview["item"]}

    res1 = guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_submit)
    res2 = guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_submit)
    assert res1 == res2 == {"status": "committed", "order_id": "ord-1", "item": "x"}
    assert calls[0] == 1


def test_r2_expiry_and_outcome_unknown(tmp_path: Path) -> None:
    now = [2000.0]
    guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=60, clock=lambda: now[0])

    prep_exp = guard.prepare(person_id="p1", args={"item": "old"}, preview={"item": "old"})
    now[0] += 61.0
    with pytest.raises(R2Error) as exp_err:
        guard.commit(person_id="p1", confirm_token=prep_exp.confirm_token, submit=lambda _p: {})
    assert exp_err.value.code == "token_expired"

    prep_fail = guard.prepare(person_id="p1", args={"item": "boom"}, preview={"item": "boom"})
    calls = [0]

    def _timeout(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        raise TimeoutError("network timeout after send")

    with pytest.raises(R2Error) as unk:
        guard.commit(person_id="p1", confirm_token=prep_fail.confirm_token, submit=_timeout)
    assert unk.value.code == "outcome_unknown"
    # Replaying the token returns the recorded outcome_unknown without re-invoking submit
    replay = guard.commit(person_id="p1", confirm_token=prep_fail.confirm_token, submit=_timeout)
    assert replay == {"status": "outcome_unknown", "retryable": False}
    assert calls[0] == 1


def test_r2_interrupted_submitting_replay_fails_closed(tmp_path: Path) -> None:
    now = [3000.0]
    guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=60, clock=lambda: now[0])
    prep = guard.prepare(person_id="p1", args={"item": "crash"}, preview={"item": "crash"})

    calls = [0]

    def _crash_once(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        if calls[0] == 1:
            raise SystemExit("simulated crash during submit")
        return {"order_id": "duplicate-order"}

    with pytest.raises(SystemExit):
        guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_crash_once)
    assert calls[0] == 1

    # Persisted state is left in "submitting" after the process crash.
    persisted = json.loads((tmp_path / "r2_actions.json").read_text(encoding="utf-8"))
    assert len(persisted["tokens"]) == 1
    record = next(iter(persisted["tokens"].values()))
    assert record["status"] == "submitting"
    assert persisted["daily"]["count"] == 1

    # Replay after restart must fail closed, transition to outcome_unknown, and never re-run submit.
    restarted_guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=60, clock=lambda: now[0])
    with pytest.raises(R2Error) as replay_err:
        restarted_guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_crash_once)
    assert replay_err.value.code == "outcome_unknown"
    assert calls[0] == 1

    persisted_after = json.loads((tmp_path / "r2_actions.json").read_text(encoding="utf-8"))
    record_after = next(iter(persisted_after["tokens"].values()))
    assert record_after["status"] == "outcome_unknown"
    assert record_after["outcome"] == {"status": "outcome_unknown", "retryable": False}
    assert persisted_after["daily"]["count"] == 1

    # Subsequent replay returns the recorded outcome_unknown without invoking submit.
    second_replay = restarted_guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_crash_once)
    assert second_replay == {"status": "outcome_unknown", "retryable": False}
    assert calls[0] == 1


def test_r2_submitting_replay_fails_closed_even_if_expired_or_at_cap(tmp_path: Path) -> None:
    now = [4000.0]
    guard = R2ActionGuard(tmp_path, max_daily=1, ttl_seconds=60, clock=lambda: now[0])
    prep = guard.prepare(person_id="p1", args={"item": "cap"}, preview={"item": "cap"})

    calls = [0]

    def _crash(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        raise SystemExit("crash at cap")

    with pytest.raises(SystemExit):
        guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_crash)
    assert calls[0] == 1

    # Token is now expired and daily cap (1/1) is already consumed.
    now[0] += 120.0
    with pytest.raises(R2Error) as replay_err:
        guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_crash)
    assert replay_err.value.code == "outcome_unknown"
    assert calls[0] == 1

    persisted = json.loads((tmp_path / "r2_actions.json").read_text(encoding="utf-8"))
    record = next(iter(persisted["tokens"].values()))
    assert record["status"] == "outcome_unknown"
    assert record["outcome"] == {"status": "outcome_unknown", "retryable": False}
    assert persisted["daily"]["count"] == 1


@pytest.mark.parametrize("bad_status", [None, "", "unknown", "cancelled"])
def test_r2_unknown_or_missing_status_fails_closed(tmp_path: Path, bad_status: object) -> None:
    now = [5000.0]
    guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=60, clock=lambda: now[0])
    prep = guard.prepare(person_id="p1", args={"item": "bad"}, preview={"item": "bad"})

    ledger = tmp_path / "r2_actions.json"
    data = json.loads(ledger.read_text(encoding="utf-8"))
    record = next(iter(data["tokens"].values()))
    if bad_status is None:
        record.pop("status", None)
    else:
        record["status"] = bad_status
    ledger.write_text(json.dumps(data), encoding="utf-8")

    calls = [0]

    def _submit(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        return {"order_id": "should-not-run"}

    with pytest.raises(R2Error) as err:
        guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_submit)
    assert err.value.code == "state_corrupt"
    assert calls[0] == 0


def test_r2_corrupt_or_oversized_ledger_fails_closed_without_resetting_caps(tmp_path: Path) -> None:
    now = [6000.0]
    guard = R2ActionGuard(tmp_path, max_daily=2, ttl_seconds=60, clock=lambda: now[0])
    ledger = tmp_path / "r2_actions.json"

    # Malformed JSON must fail closed and not be overwritten by prepare().
    ledger.write_text("{truncated", encoding="utf-8")
    with pytest.raises(R2Error) as err:
        guard.prepare(person_id="p1", args={"item": "a"}, preview={"item": "a"})
    assert err.value.code == "state_corrupt"
    assert ledger.read_text(encoding="utf-8") == "{truncated"

    # Invalid top-level schema must fail closed.
    ledger.write_text('{"tokens": [], "daily": {}}', encoding="utf-8")
    with pytest.raises(R2Error) as err2:
        guard.prepare(person_id="p1", args={"item": "b"}, preview={"item": "b"})
    assert err2.value.code == "state_corrupt"

    # Oversized ledger (> 512 KiB) must fail closed rather than silently resetting daily caps.
    oversized = json.dumps({"tokens": {"k": {"pad": "x" * (520 * 1024)}}, "daily": {"day": "1970-01-01", "count": 2}})
    ledger.write_text(oversized, encoding="utf-8")
    with pytest.raises(R2Error) as err3:
        guard.prepare(person_id="p1", args={"item": "c"}, preview={"item": "c"})
    assert err3.value.code == "state_corrupt"
    assert len(ledger.read_bytes()) > 512 * 1024

    # prepare() itself refuses a payload that would leave no recovery headroom under 512 KiB.
    ledger.unlink()
    with pytest.raises(R2Error) as err4:
        guard.prepare(person_id="p1", args={"item": "huge"}, preview={"blob": "y" * (524_200)})
    assert err4.value.code == "state_corrupt"
    assert not ledger.exists()


@pytest.mark.parametrize(
    "bad_daily",
    [
        {},
        {"count": 1},
        {"day": "1970-01-01"},
        {"day": "not-a-date", "count": 1},
        {"day": "1970-W01-4", "count": 1},
        {"day": "1970-01-01", "count": True},
        {"day": "1970-01-01", "count": -1},
    ],
)
def test_r2_malformed_daily_accounting_fails_closed_without_cap_reset(
    tmp_path: Path, bad_daily: dict[str, object]
) -> None:
    now = [7000.0]
    guard = R2ActionGuard(tmp_path, max_daily=1, ttl_seconds=60, clock=lambda: now[0])
    prep1 = guard.prepare(person_id="p1", args={"item": "first"}, preview={"item": "first"})
    guard.commit(person_id="p1", confirm_token=prep1.confirm_token, submit=lambda _p: {"order_id": "o1"})

    ledger = tmp_path / "r2_actions.json"
    data = json.loads(ledger.read_text(encoding="utf-8"))
    data["daily"] = bad_daily
    ledger.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(R2Error) as err:
        guard.prepare(person_id="p1", args={"item": "second"}, preview={"item": "second"})
    assert err.value.code == "state_corrupt"


def test_r2_near_limit_large_submit_result_and_many_recoveries_stay_readable(tmp_path: Path) -> None:
    now = [8000.0]
    guard = R2ActionGuard(tmp_path, max_daily=100, ttl_seconds=600, clock=lambda: now[0])

    # Fill ledger close to 512 KiB, then prepare + commit with a large submit result.
    pad_prep = guard.prepare(person_id="p1", args={"item": "pad"}, preview={"blob": "a" * (488 * 1024)})
    guard.commit(person_id="p1", confirm_token=pad_prep.confirm_token, submit=lambda _p: {"ok": True})

    prep_big_res = guard.prepare(person_id="p1", args={"item": "big-res"}, preview={"item": "big-res"})
    calls = [0]

    def _huge_result(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        return {"payload": "z" * (32 * 1024)}

    first = guard.commit(person_id="p1", confirm_token=prep_big_res.confirm_token, submit=_huge_result)
    assert first == {"status": "committed", "truncated": True}
    assert (tmp_path / "r2_actions.json").stat().st_size <= 512 * 1024

    # Replay must still succeed cleanly without state_corrupt or resubmission.
    replay = guard.commit(person_id="p1", confirm_token=prep_big_res.confirm_token, submit=_huge_result)
    assert replay == {"status": "committed", "truncated": True}
    assert calls[0] == 1

    # Prepare as many small tokens as fit; every single one must recover cleanly if interrupted during submit.
    tokens: list[str] = []
    for idx in range(100):
        try:
            tokens.append(guard.prepare(person_id="p1", args={"i": idx}, preview={"i": idx}).confirm_token)
        except R2Error as err:
            assert err.code == "state_corrupt"
            break
    assert len(tokens) >= 55

    def _crash(_p: dict[str, object]) -> dict[str, object]:
        raise SystemExit("boom")

    for tok in tokens:
        with pytest.raises(SystemExit):
            guard.commit(person_id="p1", confirm_token=tok, submit=_crash)
    for tok in tokens:
        with pytest.raises(R2Error) as rec_err:
            guard.commit(person_id="p1", confirm_token=tok, submit=_crash)
        assert rec_err.value.code == "outcome_unknown"
    assert (tmp_path / "r2_actions.json").stat().st_size <= 512 * 1024


def test_r2_submit_mutating_nested_preview_does_not_alter_ledger_or_eat_reserve(tmp_path: Path) -> None:
    now = [9000.0]
    guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=600, clock=lambda: now[0])
    prep1 = guard.prepare(person_id="p1", args={"item": "nested"}, preview={"nested": {"list": [1]}})
    prep2 = guard.prepare(person_id="p1", args={"item": "sibling"}, preview={"blob": "a" * (510 * 1024)})

    def _mutate_preview(preview: dict[str, object]) -> dict[str, object]:
        nested = preview["nested"]
        assert isinstance(nested, dict)
        nested["bloated"] = "x" * (64 * 1024)
        return {"ok": True}

    res1 = guard.commit(person_id="p1", confirm_token=prep1.confirm_token, submit=_mutate_preview)
    assert res1 == {"status": "committed", "ok": True}
    assert (tmp_path / "r2_actions.json").stat().st_size <= 512 * 1024

    # Persisted preview for prep1 must remain unmodified, and prep2 must still commit cleanly.
    persisted = json.loads((tmp_path / "r2_actions.json").read_text(encoding="utf-8"))
    for rec in persisted["tokens"].values():
        if rec["status"] == "committed":
            assert rec["preview"] == {"nested": {"list": [1]}}
    res2 = guard.commit(person_id="p1", confirm_token=prep2.confirm_token, submit=lambda _p: {"ok": True})
    assert res2 == {"status": "committed", "ok": True}


@pytest.mark.parametrize("bad_preview", [None, "not-a-dict", [1, 2], 42])
def test_r2_corrupt_preview_fails_closed_before_submit_and_cap_reservation(tmp_path: Path, bad_preview: object) -> None:
    now = [10000.0]
    guard = R2ActionGuard(tmp_path, max_daily=5, ttl_seconds=600, clock=lambda: now[0])
    prep = guard.prepare(person_id="p1", args={"item": "bad-preview"}, preview={"item": "ok"})

    ledger = tmp_path / "r2_actions.json"
    data = json.loads(ledger.read_text(encoding="utf-8"))
    record = next(iter(data["tokens"].values()))
    record["preview"] = bad_preview
    ledger.write_text(json.dumps(data), encoding="utf-8")

    calls = [0]

    def _submit(_p: dict[str, object]) -> dict[str, object]:
        calls[0] += 1
        return {"ok": True}

    with pytest.raises(R2Error) as err:
        guard.commit(person_id="p1", confirm_token=prep.confirm_token, submit=_submit)
    assert err.value.code == "state_corrupt"
    assert calls[0] == 0

    persisted = json.loads(ledger.read_text(encoding="utf-8"))
    assert persisted["daily"]["count"] == 0
    assert next(iter(persisted["tokens"].values()))["status"] == "pending"
