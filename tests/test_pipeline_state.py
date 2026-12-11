"""pipeline_state — 바꾼 키만 저장하고, 한도 사용량(RPD)은 늘어난 만큼만 더한다(11차 보완 2).

빠른 레인(5분마다)과 벌크 레인(매시)은 동시에 돈다. 예전에는 저장할 때마다 직전에 읽은 키를 모두 다시 써서 다른 레인이 쓴 값을
되돌릴 수 있었고, Gemini 를 쓰지 않는 빠른 레인이 시작할 때 읽은 사용량을 끝날 때 다시 써서 벌크 레인의 사용량을 지웠다.
"""
import datetime
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
for _k in ("SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # config 가 import 때 확인한다. 테스트는 어디에도 접속하지 않는다

import state as pstate  # noqa: E402
from rate_limiter import RateLimitManager  # noqa: E402

UTC = datetime.timezone.utc


def hour(ago: int = 0) -> str:
    """지금에서 ago 시간 전의 사용량 칸 — 한도 칸은 실제 시각으로 정해져 검사도 실제 시각을 쓴다."""
    return RateLimitManager._rpd_bucket_key(datetime.datetime.now(UTC) - datetime.timedelta(hours=ago))


class KeyStore:
    """DB 의 pipeline_state 표처럼 키마다 한 행 — 받은 키만 쓰고 None 은 지운다(TursoStore.set_pipeline_state)."""

    def __init__(self, rows):
        self.rows = dict(rows)
        self.writes = []

    def get_pipeline_state(self):
        return {k: (dict(v) if isinstance(v, dict) else v) for k, v in self.rows.items()}

    def set_pipeline_state(self, state):
        self.writes.append(dict(state))
        for key, value in state.items():
            if value is None:
                self.rows.pop(key, None)
            else:
                self.rows[key] = value
        return True


class Base(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, pstate, "_DB_HANDLE", pstate._DB_HANDLE)
        self.db = KeyStore({"last_processed_until": "2026-12-11T00:00:00+00:00", "translation_scan_after": "CVE-2026-1",
                            "translation_scan_offset": 40, "rule_update_baseline": "b",
                            "rpd": {"gemini_35": {hour(1): 7}}})
        pstate._DB_HANDLE = self.db


class StateWriteTests(Base):
    def test_each_writer_touches_only_its_own_keys(self):
        pstate.write_watermark(datetime.datetime(2026, 12, 11, 4, tzinfo=UTC), failures={"CVE-2026-2": 1})
        pstate.write_backfill_cursor("CVE-2026-9")
        pstate.write_rule_update_baseline("b2")
        pstate.write_rule_window_baseline("w")
        pstate.write_rule_units_seen({"crowdsec_appsec": "t"})
        self.assertEqual([sorted(w) for w in self.db.writes], [
            ["failures", "last_processed_until", "quarantined"], ["translation_scan_after", "translation_scan_offset"],
            ["rule_update_baseline"], ["rule_window_baseline"], ["rule_units_seen"]])
        self.assertEqual(self.db.rows["rpd"], {"gemini_35": {hour(1): 7}}, "한도 사용량은 건드리지 않는다")
        self.assertNotIn("translation_scan_offset", self.db.rows, "옛 번역 위치 키는 지운다")
        self.assertNotIn("quarantined", self.db.rows, "빈 격리 목록은 지운다")

    def test_a_stale_read_does_not_revert_another_lanes_key(self):
        # 빠른 레인이 상태를 읽은 뒤 벌크 레인이 번역 위치를 옮겼다 — 예전에는 빠른 레인의 워터마크 저장이 옛 위치로 되돌렸다.
        stale = self.db.get_pipeline_state()
        self.db.rows["translation_scan_after"] = "CVE-2026-500"
        with mock.patch.object(self.db, "get_pipeline_state", return_value=stale):
            pstate.write_watermark(datetime.datetime(2026, 12, 11, 4, tzinfo=UTC))
            pstate.write_rule_window_baseline("w")
        self.assertEqual(self.db.rows["translation_scan_after"], "CVE-2026-500")

    def test_file_fallback_keeps_other_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "pipeline_state.json")
            with open(target, "w", encoding="utf-8") as f:
                f.write('{"rpd": {"gemini_35": {"x": 1}}, "translation_scan_after": "CVE-2026-1", "translation_scan_offset": 3}')
            pstate._DB_HANDLE = False   # DB 연결이 없을 때 — 파일에 쓴다
            with mock.patch.object(pstate, "_STATE_PATH", target):
                pstate.write_backfill_cursor("CVE-2026-2")
                data = pstate._read_file()
        self.assertEqual(data, {"rpd": {"gemini_35": {"x": 1}}, "translation_scan_after": "CVE-2026-2"})


class RpdMergeTests(Base):
    def lane(self):
        rl = RateLimitManager()
        rl.import_rpd_state(pstate.read_rpd_state())
        return rl

    def calls(self, rl, n):
        for _ in range(n):
            rl.record_call("gemini_35")

    def test_fast_lane_without_calls_keeps_bulk_usage(self):
        fast = self.lane()          # 빠른 레인이 먼저 읽는다(사용량 7)
        bulk = self.lane()
        self.calls(bulk, 3)
        pstate.merge_rpd_state(bulk.take_rpd_delta())
        pstate.merge_rpd_state(fast.take_rpd_delta())   # 빠른 레인은 Gemini 를 쓰지 않았다 — 아무것도 쓰지 않는다
        self.assertEqual(self.db.rows["rpd"], {"gemini_35": {hour(1): 7, hour(0): 3}})
        self.assertEqual(len(self.db.writes), 1)

    def test_two_lanes_add_up(self):
        a, b = self.lane(), self.lane()
        self.calls(a, 2)
        self.calls(b, 5)
        pstate.merge_rpd_state(a.take_rpd_delta())
        pstate.merge_rpd_state(b.take_rpd_delta())
        self.assertEqual(self.db.rows["rpd"]["gemini_35"], {hour(1): 7, hour(0): 7})

    def test_what_was_taken_is_not_counted_twice(self):
        a = self.lane()
        self.calls(a, 2)
        pstate.merge_rpd_state(a.take_rpd_delta())
        self.assertEqual(a.take_rpd_delta(), {})
        self.calls(a, 1)
        pstate.merge_rpd_state(a.take_rpd_delta())
        self.assertEqual(self.db.rows["rpd"]["gemini_35"][hour(0)], 3)

    def test_old_hours_are_dropped(self):
        self.db.rows["rpd"] = {"gemini_35": {hour(30): 50, hour(1): 7}, "gemma_31b": {hour(40): 9}}
        a = self.lane()
        self.calls(a, 1)
        pstate.merge_rpd_state(a.take_rpd_delta())
        self.assertEqual(self.db.rows["rpd"], {"gemini_35": {hour(1): 7, hour(0): 1}})

    def test_exhausted_mark_is_carried(self):
        a = self.lane()
        a.mark_rpd_exhausted("gemini_35")
        pstate.merge_rpd_state(a.take_rpd_delta())
        nxt = self.lane()
        self.assertTrue(nxt.is_rpd_exhausted("gemini_35"), "한도를 다 쓴 표시가 다음 실행으로 이월된다")


if __name__ == "__main__":
    unittest.main()
