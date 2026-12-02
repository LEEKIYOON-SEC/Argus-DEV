"""제목 되돌리기 — 예전 제목 다시 만들기가 제품 이름까지 바꾼 제목만 예전 제목으로 되돌린다 (DECISIONS 2026-12-02 9차)"""
import json
import os
import sqlite3
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

# libsql 은 SQLite 호환이다 — 메모리 SQLite 로 같은 SQL 을 돌린다.
if "libsql" not in sys.modules:
    _stub = types.ModuleType("libsql")
    _stub.connect = lambda database=None, auth_token=None: sqlite3.connect(":memory:", check_same_thread=False)
    sys.modules["libsql"] = _stub

import restore_titles  # noqa: E402
import translation  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402

RULE = translation.TITLE_RULE


def _db():
    return TursoStore(url="libsql://test", auth_token="t")


def _add(db, cve_id, **state):
    st = {"id": cve_id, "tier": "T0", "title": f"{cve_id} vulnerability", "fired_triggers": ["kev"]}
    st.update(state)
    db.upsert_cve({"id": cve_id, "last_alert_state": st, "updated_at": "2026-12-01T00:00:00+00:00"})


def _state(db, cve_id):
    return db.get_cve(cve_id)["last_alert_state"]


class DecideTests(unittest.TestCase):

    def test_titles_whose_product_words_changed_are_restored(self):
        for old, now in (("Ivanti Sentry 취약점", "ivanti Sentry OS 커맨드 인젝션 취약점"),
                         ("NGINX ngx_http_v2_module 취약점", "F5 NGINX Plus 힙 버퍼 오버플로우 취약점"),
                         ("Apple iOS 및 iPadOS 취약점", "Apple iOS and iPadOS 메모리 손상 취약점"),
                         ("NETGEAR 라우터 및 Orbi WiFi 시스템의 FunJSQ 모듈 HTTP 서버 취약점",
                          "netgear rbr20 firmware 커맨드 인젝션 취약점"),
                         ("FortiSandbox 취약점", "Fortinet FortiSandbox OS 커맨드 인젝션 취약점")):
            self.assertEqual(restore_titles.decide(old, {"title_ko": now}), "restore", now)

    def test_titles_that_kept_their_product_words_stay(self):
        for old, now in (("Google Chrome 취약점", "Google Chrome Type Confusion 취약점"),
                         ("Talend ESB Runtime 5.1 버전의 보안 취약점", "Talend ESB Runtime 5.1 버전 XSS 취약점"),
                         ("Apple iOS 및 iPadOS 취약점", "Apple iOS 및 iPadOS Out-of-bounds Write 취약점")):
            self.assertEqual(restore_titles.decide(old, {"title_ko": now}), "kept", now)
        self.assertEqual(restore_titles.decide("Google Chrome 취약점", {"title_ko": " Google Chrome 취약점 "}), "same")
        self.assertEqual(restore_titles.decide("Google Chrome 취약점", {"title": "x"}), "other")
        self.assertEqual(restore_titles.decide("Google Chrome 취약점", None), "missing")


class RunTests(unittest.TestCase):

    def setUp(self):
        self.db = _db()
        _add(self.db, "CVE-2026-0001", title_ko="ivanti Sentry OS 커맨드 인젝션 취약점", ko_rule=RULE,
             desc_ko="인증 없이 명령을 실행할 수 있다.")
        _add(self.db, "CVE-2026-0002", title_ko="Google Chrome Type Confusion 취약점", ko_rule=RULE)
        _add(self.db, "CVE-2026-0003", title_ko="Apple macOS 취약점", ko_rule=RULE, ko_tried="CVE-2026-0003 vulnerability")
        self.titles = {"CVE-2026-0001": "Ivanti Sentry 취약점", "CVE-2026-0002": "Google Chrome 취약점",
                       "CVE-2026-0003": "Apple macOS 취약점", "CVE-2026-0009": "Oracle Database 취약점"}

    def test_dry_run_counts_and_writes_nothing(self):
        self.assertEqual(restore_titles.run(self.db, self.titles, dry_run=True), 0)
        self.assertEqual(_state(self.db, "CVE-2026-0001")["title_ko"], "ivanti Sentry OS 커맨드 인젝션 취약점")
        self.assertFalse(self.db.has_full_export_flag())
        _patches, counts, _ = restore_titles.plan(self.titles, self.db.get_cves(list(self.titles))[0])
        self.assertEqual(dict(counts), {"restore": 1, "kept": 1, "same": 1, "missing": 1})

    def test_restores_only_changed_product_words_and_lets_the_title_be_made_again(self):
        self.assertEqual(restore_titles.run(self.db, self.titles, dry_run=False), 1)
        st = _state(self.db, "CVE-2026-0001")
        self.assertEqual((st["title_ko"], st["ko_rule"], st["ko_tried"]), ("Ivanti Sentry 취약점", 0, ""))
        self.assertEqual((st["desc_ko"], st["fired_triggers"]), ("인증 없이 명령을 실행할 수 있다.", ["kev"]),
                         "제목 키만 바꾼다")
        self.assertEqual(_state(self.db, "CVE-2026-0002")["title_ko"], "Google Chrome Type Confusion 취약점")
        self.assertEqual(_state(self.db, "CVE-2026-0003")["ko_tried"], "CVE-2026-0003 vulnerability",
                         "예전 제목 그대로인 행은 건드리지 않는다")
        self.assertTrue(self.db.has_full_export_flag(), "화면 데이터를 전량 다시 내보낸다")
        ids = [r["id"] for r in self.db.get_title_regen_candidates(limit=10, rule=RULE)]
        self.assertEqual(ids, ["CVE-2026-0001"], "되돌린 행은 제목 다시 만들기가 다시 꺼낸다")
        item = translation.make_item("CVE-2026-0001", _state(self.db, "CVE-2026-0001"))
        self.assertTrue(translation.asks_type(item))
        self.assertEqual(item["base"], "Ivanti Sentry")
        self.assertEqual(restore_titles.run(self.db, self.titles, dry_run=False), 0, "두 번 돌려도 같은 결과")


class FileTests(unittest.TestCase):

    def test_the_title_file_holds_only_generic_titles(self):
        titles = restore_titles.load()
        with open(restore_titles.FILE, encoding="utf-8") as f:
            meta = json.load(f)
        self.assertEqual(len(titles), 2894, "2026-12-01 운영 export 의 유형 없는 제목")
        self.assertEqual(len(meta["exports"]), 2)
        for cve_id, title in titles.items():
            self.assertRegex(cve_id, r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(translation.is_generic_title(title), title)
            self.assertTrue(translation.product_part(title), title)


if __name__ == "__main__":
    unittest.main()
