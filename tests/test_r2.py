from __future__ import annotations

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
