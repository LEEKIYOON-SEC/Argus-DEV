"""번역 — 실패는 표시하지 않는다 · 우선 순서 · 제목 규칙 · '제품 이름 + 취약점' 다시 만들기 (INVARIANTS §6-4 · DECISIONS 2026-11-25 '3차 개선')"""
import datetime
import json
import os
import re
import sqlite3
import sys
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
for _k in ("GH_TOKEN", "SLACK_WEBHOOK_URL", "GEMINI_API_KEY", "TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"):
    os.environ.setdefault(_k, "test")  # config 가 import 때 확인한다. 테스트는 어디에도 접속하지 않는다

# libsql 은 SQLite 호환이다 — 메모리 SQLite 로 같은 SQL 을 돌린다.
if "libsql" not in sys.modules:
    _stub = types.ModuleType("libsql")
    _stub.connect = lambda database=None, auth_token=None: sqlite3.connect(":memory:", check_same_thread=False)
    sys.modules["libsql"] = _stub


def _stub_genai():
    """google-genai 가 없는 곳에서도 main 을 들여올 수 있게 빈 껍데기를 넣는다 — 모델은 아래 FakeModels 가 대신한다."""
    class _Any:
        def __init__(self, *a, **k):
            pass

        def __call__(self, *a, **k):
            return _Any()

        def __getattr__(self, name):
            return _Any()

    genai = types.ModuleType("google.genai")
    gtypes = types.ModuleType("google.genai.types")
    gtypes.__getattr__ = lambda name: _Any
    genai.Client = _Any
    genai.types = gtypes
    try:
        import google
    except ImportError:
        google = types.ModuleType("google")
        google.__path__ = []
        sys.modules["google"] = google
    google.genai = genai
    sys.modules["google.genai"] = genai
    sys.modules["google.genai.types"] = gtypes


try:
    from google import genai as _real_genai  # noqa: F401
except ImportError:
    _stub_genai()

import main  # noqa: E402
import state as pstate  # noqa: E402
import translation  # noqa: E402
from config import config  # noqa: E402
from rate_limiter import rate_limit_manager  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402

RULE = translation.TITLE_RULE
_SLEEP = time.sleep
TODAY = datetime.datetime.now(datetime.timezone.utc).date()
RECENT = (TODAY - datetime.timedelta(days=3)).isoformat()


def fail(_line):
    raise RuntimeError("503 UNAVAILABLE. The model is overloaded. Please try again later.")


class FakeModels:
    """일괄 번역 지시문의 번호 줄('1. Title: …')마다 answer(줄)로 답한다. None 이면 그 항목을 답에서 뺀다.
    유형만 묻는 지시문(type_ko)이면 answer 의 첫 값을 유형으로 답한다."""

    def __init__(self, answer):
        self.answer = answer
        self.prompts = []

    def generate_content(self, model, contents, config=None):
        self.prompts.append(contents)
        key = "type_ko" if '"type_ko"' in contents else "title_ko"
        out = []
        for n, line in re.findall(r"^(\d+)\. (Title: .*)$", contents, re.MULTILINE):
            res = self.answer(line)
            if res is not None:
                out.append({"n": int(n), key: res[0], "desc_ko": res[1]})
        return types.SimpleNamespace(text=json.dumps(out, ensure_ascii=False), usage_metadata=None)

    def titles(self):
        return [t for p in self.prompts for t in re.findall(r"^\d+\. Title: (.*?) / ", p, re.MULTILINE)]


class RawModels(FakeModels):
    """응답 글을 그대로 정한다 — 깨진 답을 흉내 낸다."""

    def __init__(self, text):
        super().__init__(answer=None)
        self.text = text

    def generate_content(self, model, contents, config=None):
        self.prompts.append(contents)
        return types.SimpleNamespace(text=self.text, usage_metadata=None)


def _db():
    return TursoStore(url="libsql://test", auth_token="t")


def _add(db, cve_id, tier="T2", published="2019-05-01", **state):
    st = {"id": cve_id, "tier": tier, "published": published,
          "title": f"{cve_id} product flaw lets remote attackers run code",
          "description": "A flaw in the product lets remote attackers run arbitrary commands on the server."}
    st.update(state)
    db.upsert_cve({"id": cve_id, "last_alert_state": st, "updated_at": "2026-11-25T00:00:00+00:00"})


def _state(db, cve_id):
    return db.get_cve(cve_id)["last_alert_state"]


class TranslateRunTests(unittest.TestCase):
    """실제 translate_tracked · 실제 SQL(메모리 SQLite) · 가짜 모델."""

    def setUp(self):
        self.db = _db()
        pstate._DB_HANDLE = self.db
        patches = [mock.patch.object(rate_limit_manager, "check_and_wait", return_value=True),
                   mock.patch.object(main, "_gemini_backoff", return_value=0),
                   mock.patch.object(main.time, "sleep", return_value=None),
                   mock.patch.dict(config.PERFORMANCE, {"translation_batch_size": 1,
                                                        "translation_concurrency": 1})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, pstate, "_DB_HANDLE", None)
        self.addCleanup(setattr, main, "gemini_client", main.gemini_client)

    def use(self, answer):
        models = FakeModels(answer)
        main.gemini_client = types.SimpleNamespace(models=models)
        return models

    def run_once(self, seconds=600):
        return main.translate_tracked(self.db, time.time() + seconds)

    def test_failed_calls_leave_no_mark_and_are_sent_again(self):
        _add(self.db, "CVE-2026-0001", tier="T0")
        models = self.use(fail)
        self.assertEqual(self.run_once(), 0)
        st = _state(self.db, "CVE-2026-0001")
        for key in ("ko_tried", "ko_rule", "title_ko", "desc_ko"):
            self.assertNotIn(key, st, "서버 오류는 '시도함'이 아니다")
        sent = len(models.prompts)
        self.assertGreater(sent, 0)
        self.run_once()
        self.assertGreater(len(models.prompts), sent, "실패한 행은 다음 회차에 다시 보낸다")

    def test_empty_answers_are_counted_apart_leave_no_mark_and_are_sent_again(self):
        _add(self.db, "CVE-2026-0005", tier="T0")

        class EmptyModels(FakeModels):
            def generate_content(self, model, contents, config=None):
                self.prompts.append(contents)
                return types.SimpleNamespace(text="", candidates=[], prompt_feedback=None, usage_metadata=None)

        models = EmptyModels(answer=None)
        main.gemini_client = types.SimpleNamespace(models=models)
        before = dict(main._TR_STATS)
        self.assertEqual(self.run_once(), 0)
        self.assertEqual(main._TR_STATS.get("en_empty", 0) - before.get("en_empty", 0), 1, "빈 답은 '빈 답'으로 센다")
        self.assertEqual(main._TR_STATS.get("en_parse", 0), before.get("en_parse", 0), "'답 형식 깨짐'이 아니다")
        self.assertEqual(len(models.prompts), 1, "빈 답이면 다음 모델로 넘기지 않는다(답 형식 깨짐과 같다)")
        st = _state(self.db, "CVE-2026-0005")
        self.assertFalse({"ko_tried", "ko_rule", "title_ko"} & set(st), "빈 답은 '시도함'이 아니다")
        self.run_once()
        self.assertEqual(len(models.prompts), 2, "다음 회차가 다시 보낸다")

    def test_rows_not_reached_before_the_deadline_are_not_marked(self):
        for i in range(3):
            _add(self.db, f"CVE-2026-000{i}", tier="T0")

        def slow(_line):
            _SLEEP(0.4)
            return "제품 원격 코드 실행 취약점", "원격 공격자가 서버에서 명령을 실행할 수 있다."

        models = self.use(slow)
        self.assertEqual(self.run_once(seconds=0.2), 1, "시간 안에 시작한 한 건만 답을 받았다")
        self.assertEqual(len(models.prompts), 1)
        states = [_state(self.db, f"CVE-2026-000{i}") for i in range(3)]
        self.assertEqual(sum("title_ko" in s for s in states), 1)
        self.assertFalse([s for s in states if "title_ko" not in s and ("ko_tried" in s or "ko_rule" in s)],
                         "시간 초과로 못 보낸 행에 표시가 남았다")

    def test_items_missing_from_the_answer_are_not_marked(self):
        _add(self.db, "CVE-2026-0003", tier="T0")
        self.use(lambda line: None)
        self.run_once()
        self.assertNotIn("ko_tried", _state(self.db, "CVE-2026-0003"))

    def test_broken_answer_keeps_the_readable_items_and_is_not_resent_one_by_one(self):
        for i in (1, 2, 3):
            _add(self.db, f"CVE-2026-004{i}", tier="T0")
        models = RawModels('[{"n":1,"title_ko":"제품 원격 코드 실행 취약점","desc_ko":"원격으로 코드가 실행된다."},'
                           '{"n":2,"title_ko":"제품 "따옴표" 취약점","desc_ko":"깨진 항목"},{"n":3,"title_ko":"잘린')
        main.gemini_client = types.SimpleNamespace(models=models)
        with mock.patch.dict(config.PERFORMANCE, {"translation_batch_size": 3}):
            self.assertEqual(self.run_once(), 1)
            self.assertEqual(len(models.prompts), 1, "깨진 묶음을 한 건씩 다시 보내지 않는다")
            got = [cid for cid in ("CVE-2026-0041", "CVE-2026-0042", "CVE-2026-0043")
                   if "title_ko" in _state(self.db, cid)]
            self.assertEqual(len(got), 1)
            for cid in ("CVE-2026-0041", "CVE-2026-0042", "CVE-2026-0043"):
                if cid not in got:
                    self.assertFalse({"ko_tried", "ko_rule"} & set(_state(self.db, cid)), "못 읽은 항목은 표시 없이")
            models.text = "Sorry, I can't help with that."
            self.assertEqual(self.run_once(), 0)
            self.assertEqual(len(models.prompts), 2, "다음 회차가 못 읽은 두 건을 한 묶음으로 다시 보낸다")
            self.assertEqual(len(re.findall(r"^\d+\. Title:", models.prompts[-1], re.MULTILINE)), 2)

    def test_english_answer_is_marked_once_and_not_sent_again(self):
        title = "Xen Orchestra: Empty-object login token"
        _add(self.db, "CVE-2026-0010", tier="T1", title=title)
        models = self.use(lambda line: (title, "Xen Orchestra 에서 빈 객체 토큰으로 로그인할 수 있다."))
        self.assertEqual(self.run_once(), 1, "설명은 한국어로 왔다")
        st = _state(self.db, "CVE-2026-0010")
        self.assertEqual((st.get("ko_tried"), st.get("ko_rule")), (title, RULE))
        self.assertNotIn("title_ko", st)
        self.assertEqual(st["desc_ko"], "Xen Orchestra 에서 빈 객체 토큰으로 로그인할 수 있다.")
        sent = len(models.prompts)
        self.run_once()
        self.assertEqual(len(models.prompts), sent, "같은 제목 · 같은 규칙이면 다시 보내지 않는다")

    def test_marks_left_before_this_rule_are_retried(self):
        title = "Foo Manager allows privilege escalation via crafted requests"
        _add(self.db, "CVE-2026-0011", tier="T1", title=title, ko_tried=title)
        self.use(lambda line: ("Foo Manager 권한 상승 취약점", "조작한 요청으로 권한을 높일 수 있다."))
        self.run_once()
        st = _state(self.db, "CVE-2026-0011")
        self.assertEqual(st["title_ko"], "Foo Manager 권한 상승 취약점")
        self.assertEqual(st["ko_rule"], RULE)

    def test_cve_id_title_is_written_from_the_description_and_cwe(self):
        _add(self.db, "CVE-2026-0020", tier="T0", title="CVE-2026-0020", cwe=["CWE-502"],
             description="SGLang allows unauthenticated pickle deserialization through /update_weights.",
             desc_ko="SGLang 에서 인증 없이 pickle 역직렬화가 일어난다.",
             affected=[{"vendor": "SGLang", "product": "SGLang"}])
        models = self.use(lambda line: ("SGLang 안전하지 않은 역직렬화 취약점", ""))
        self.assertEqual(self.run_once(), 1)
        st = _state(self.db, "CVE-2026-0020")
        self.assertEqual(st["title_ko"], "SGLang 안전하지 않은 역직렬화 취약점")
        self.assertEqual(st["desc_ko"], "SGLang 에서 인증 없이 pickle 역직렬화가 일어난다.", "한국어 설명은 그대로 둔다")
        prompt = models.prompts[0]
        self.assertIn("Title: (none) / Product: SGLang / CWE: CWE-502 안전하지 않은 역직렬화 / "
                      "Desc: SGLang allows unauthenticated", prompt)
        self.assertIn("Name the vulnerability type in the title", prompt)

    def test_cve_id_answer_is_not_a_title(self):
        _add(self.db, "CVE-2026-0021", tier="T0", title="CVE-2026-0021")
        self.use(lambda line: ("CVE-2026-0021", "원격 공격자가 명령을 실행할 수 있다."))
        self.run_once()
        st = _state(self.db, "CVE-2026-0021")
        self.assertNotIn("title_ko", st)
        self.assertEqual(st["ko_tried"], "CVE-2026-0021")

    def test_alert_tiers_and_recent_rows_go_before_the_id_rotation(self):
        _add(self.db, "CVE-2019-0001", tier="T2", published="2019-01-01", title="Old product flaw lets attackers in")
        _add(self.db, "CVE-2026-0100", tier="T2", published=RECENT, title="Recent product flaw lets attackers in")
        _add(self.db, "CVE-2026-0101", tier="T1", published="2018-06-01", title="Weaponized product flaw lets attackers in")
        _add(self.db, "CVE-2026-0102", tier="T0", published="2017-06-01", title="Exploited product flaw lets attackers in")
        _add(self.db, "CVE-2026-0103", tier="T3", published="2016-06-01", title="제품 원격 코드 실행 취약점",
             desc_ko="원격 공격자가 들어올 수 있다.")
        _add(self.db, "CVE-2026-0104", tier="T1", published="2018-07-01", title="Alerted product flaw lets attackers in")
        self.db.upsert_cve({"id": "CVE-2026-0104", "last_alert_at": "2026-11-20T00:00:00+09:00"})
        models = self.use(lambda line: ("제품 원격 코드 실행 취약점", "원격 공격자가 들어올 수 있다."))
        self.assertEqual(self.run_once(), 5)
        self.assertEqual([t.split()[0] for t in models.titles()], ["Exploited", "Alerted", "Recent", "Weaponized", "Old"],
                         "T0 → 알림이 나간 T1 → 최근 공개 → 알림 없이 조용히 들어온 예전 T1(2026-12 11차) → 나머지는 CVE 번호 "
                         "순서. 우선 처리한 행은 같은 회차에 다시 보내지 않는다")

    def test_generic_titles_get_only_a_type_after_their_own_product_words(self):
        _add(self.db, "CVE-2026-0200", tier="T0", title="Apple iOS and iPadOS vulnerability",
             title_ko="Apple iOS 및 iPadOS 취약점",
             description="Processing a maliciously crafted image may lead to arbitrary code execution.",
             desc_ko="악성 이미지를 처리하면 임의 코드가 실행될 수 있다.",
             affected=[{"vendor": "Apple", "product": "iOS and iPadOS"}])
        _add(self.db, "CVE-2026-0201", tier="T2", title="Oracle WebLogic Server vulnerability",
             title_ko="Oracle WebLogic Server 취약점", desc_ko="원격 공격자가 서버를 장악할 수 있다.")
        _add(self.db, "CVE-2026-0202", tier="T2", title="WordPress Foo plugin <= 1.0 - SQL Injection",
             title_ko="WordPress Foo 플러그인 <= 1.0 - SQL Injection 취약점", desc_ko="SQL 문을 조작할 수 있다.")
        _add(self.db, "CVE-2026-0203", tier="T2", title="Apache Tomcat RCE",
             title_ko="Apache Tomcat 원격 코드 실행 취약점", desc_ko="원격 코드가 실행된다.")
        answers = {"Apple iOS 및 iPadOS 취약점": ("임의 코드 실행", ""),
                   "Oracle WebLogic Server 취약점": ("보안", "")}
        models = self.use(lambda line: answers[re.match(r"Title: (.*?) / ", line).group(1)])
        self.assertEqual(self.run_once(), 1)
        self.assertEqual(sorted(models.titles()), sorted(answers), "유형이 있는 제목은 보내지 않는다")
        for prompt in models.prompts:
            self.assertIn('"type_ko"', prompt, "제목이 아니라 유형만 묻는다")
            self.assertNotIn("Product:", prompt, "영향 제품 칸을 주지 않는다 — 제품 이름은 지금 제목의 것")
        st = _state(self.db, "CVE-2026-0200")
        self.assertEqual(st["title_ko"], "Apple iOS 및 iPadOS 임의 코드 실행 취약점",
                         "영향 제품 칸('iOS and iPadOS')이 아니라 지금 제목의 제품 이름")
        self.assertEqual(st["desc_ko"], "악성 이미지를 처리하면 임의 코드가 실행될 수 있다.", "설명은 그대로")
        st = _state(self.db, "CVE-2026-0201")
        self.assertEqual(st["title_ko"], "Oracle WebLogic Server 취약점", "유형이 아닌 답('보안')은 쓰지 않는다")
        self.assertEqual((st["ko_rule"], st["ko_tried"]), (RULE, "Oracle WebLogic Server vulnerability"))
        for cve_id in ("CVE-2026-0202", "CVE-2026-0203"):
            st = _state(self.db, cve_id)
            self.assertEqual(st["ko_rule"], RULE, "유형이 있는 제목은 '봄'으로만 적어 다음엔 꺼내지 않는다")
            self.assertNotIn("ko_tried", st)
        sent = len(models.prompts)
        self.run_once()
        self.assertEqual(len(models.prompts), sent, "다시 볼 제목이 남지 않았다")

    def test_regeneration_keeps_the_product_words_when_the_answer_names_another_product(self):
        """2026-12-01 운영에서 바뀐 제품 이름 — 모델이 영향 제품 칸의 이름을 붙여 답해도 지금 제목의 제품 이름만 남는다."""
        _add(self.db, "CVE-2026-0210", tier="T0", title="Ivanti Sentry vulnerability", title_ko="Ivanti Sentry 취약점",
             desc_ko="인증 없이 OS 명령을 실행할 수 있다.", affected=[{"vendor": "ivanti", "product": "Sentry"}])
        _add(self.db, "CVE-2026-0211", tier="T0", title="", title_ko="NGINX ngx_http_v2_module 취약점",
             desc_ko="HTTP/2 처리 중 힙 버퍼 오버플로우가 일어난다.",
             affected=[{"vendor": "F5", "product": "NGINX Plus"}, {"vendor": "F5", "product": "NGINX Open Source"}])
        _add(self.db, "CVE-2026-0212", tier="T0", title="Microsoft SQL Server vulnerability",
             title_ko="Microsoft SQL Server 취약점", desc_ko="조작한 쿼리로 데이터를 읽을 수 있다.",
             affected=[{"vendor": "Microsoft", "product": "SQL Server"}])
        answers = {"Ivanti Sentry 취약점": ("ivanti Sentry OS 커맨드 인젝션 취약점", ""),
                   "NGINX ngx_http_v2_module 취약점": ("F5 NGINX Plus 힙 버퍼 오버플로우", ""),
                   "Microsoft SQL Server 취약점": ("SQL 인젝션", "")}
        self.use(lambda line: answers[re.match(r"Title: (.*?) / ", line).group(1)])
        self.assertEqual(self.run_once(), 3)
        self.assertEqual(_state(self.db, "CVE-2026-0210")["title_ko"], "Ivanti Sentry OS 커맨드 인젝션 취약점")
        self.assertEqual(_state(self.db, "CVE-2026-0211")["title_ko"], "NGINX ngx_http_v2_module 힙 버퍼 오버플로우 취약점")
        self.assertEqual(_state(self.db, "CVE-2026-0212")["title_ko"], "Microsoft SQL Server SQL 인젝션 취약점",
                         "제품 이름의 낱말 하나('SQL')로는 유형을 깎지 않는다")

    def test_type_requests_and_translations_are_sent_in_separate_requests(self):
        _add(self.db, "CVE-2019-0300", tier="T2", published="2019-01-01", title="Widget lets attackers read files")
        _add(self.db, "CVE-2019-0301", tier="T2", published="2019-01-01", title="Oracle WebLogic Server vulnerability",
             title_ko="Oracle WebLogic Server 취약점",
             description="Easily exploitable vulnerability allows unauthenticated attackers to take over the server.")

        def answer(line):
            if "Widget" in line:
                return "Widget 임의 파일 읽기 취약점", "파일을 읽을 수 있다."
            return "원격 코드 실행", "인증 없이 서버를 장악할 수 있다."

        models = self.use(answer)
        with mock.patch.dict(config.PERFORMANCE, {"translation_batch_size": 6}):
            self.assertEqual(self.run_once(), 2)
        self.assertEqual(len(models.prompts), 2, "같은 회차의 두 행이지만 지시문이 달라 한 요청에 섞지 않는다")
        kinds = sorted("type" if '"type_ko"' in p else "title" for p in models.prompts)
        self.assertEqual(kinds, ["title", "type"])
        type_prompt = next(p for p in models.prompts if '"type_ko"' in p)
        self.assertIn("/ Desc needed", type_prompt, "설명이 영어면 유형과 함께 설명도 묻는다")
        st = _state(self.db, "CVE-2019-0301")
        self.assertEqual((st["title_ko"], st["desc_ko"]),
                         ("Oracle WebLogic Server 원격 코드 실행 취약점", "인증 없이 서버를 장악할 수 있다."))
        self.assertEqual(_state(self.db, "CVE-2019-0300")["title_ko"], "Widget 임의 파일 읽기 취약점")

    def test_id_rotation_reads_only_rows_to_translate_and_resumes_after_the_last_id(self):
        for i in range(1, 6):
            _add(self.db, f"CVE-2019-000{i}", tier="T2", published="2019-01-01",
                 title=f"Widget {i} lets attackers read files")
        _add(self.db, "CVE-2019-0000", tier="T2", published="2019-01-01",
             title_ko="Widget 파일 읽기 취약점", desc_ko="파일을 읽을 수 있다.")
        models = self.use(lambda line: ("Widget 파일 읽기 취약점", "파일을 읽을 수 있다."))
        with mock.patch.dict(config.PERFORMANCE, {"translation_backfill_pool": 2}), \
                mock.patch.object(main, "_translation_budget", return_value=3):
            self.assertEqual(self.run_once(), 3)
            self.assertEqual([t.split()[1] for t in models.titles()], ["1", "2", "3"])
            self.assertEqual(pstate.read_backfill_cursor(), "CVE-2019-0003", "한도가 찬 곳 — 다음 회차는 그 뒤부터")
            self.assertEqual(self.run_once(), 2)
            self.assertEqual([t.split()[1] for t in models.titles()], ["1", "2", "3", "4", "5"])
            self.assertEqual(pstate.read_backfill_cursor(), "", "끝에 닿았다 — 다음 회차는 처음부터")
            sent = len(models.prompts)
            self.assertEqual(self.run_once(), 0)
            self.assertEqual(len(models.prompts), sent, "번역할 행이 없으면 아무것도 보내지 않는다")

    def test_regeneration_uses_only_what_is_left_and_keeps_to_its_cap(self):
        _add(self.db, "CVE-2026-0300", tier="T3", title="Ivanti Sentry vulnerability", title_ko="Ivanti Sentry 취약점",
             desc_ko="원격 공격자가 설정을 바꿀 수 있다.")
        _add(self.db, "CVE-2026-0301", tier="T0", title="Microsoft Office vulnerability", title_ko="Microsoft Office 취약점",
             desc_ko="문서를 열면 코드가 실행될 수 있다.")
        _add(self.db, "CVE-2019-0002", tier="T2", title="Widget allows attackers to read files")
        models = self.use(lambda line: ("제품 임의 파일 읽기 취약점", "파일을 읽을 수 있다."))
        with mock.patch.dict(config.PERFORMANCE, {"translation_regen_per_run": 1}), \
                mock.patch.object(main, "_translation_budget", return_value=2):
            self.run_once()
        self.assertEqual(models.titles(), ["Widget allows attackers to read files", "Microsoft Office 취약점"],
                         "다른 번역을 먼저 하고, 남은 한도(1건) 안에서 회차당 1건 — 등급이 높은 것부터")
        self.assertEqual(_state(self.db, "CVE-2026-0300")["title_ko"], "Ivanti Sentry 취약점")
        with mock.patch.object(main, "_translation_budget", return_value=1):
            self.run_once()
        self.assertEqual(len(models.titles()), 3)
        self.assertEqual(models.titles()[-1], "Ivanti Sentry 취약점")


class TranslationQueryTests(unittest.TestCase):
    """TursoStore 번역 쿼리 — translation.py 판정과 같은 행을 같은 순서로 꺼낸다."""

    def setUp(self):
        self.db = _db()

    def test_priority_query_takes_titles_without_hangul_in_alert_tiers_or_recent(self):
        _add(self.db, "CVE-2026-0001", tier="T2", published="2019-01-01")
        _add(self.db, "CVE-2026-0002", tier="T2", published=RECENT)
        _add(self.db, "CVE-2026-0003", tier="T1", published="2018-01-01")
        _add(self.db, "CVE-2026-0004", tier="T0", published="2017-01-01", title="CVE-2026-0004")
        _add(self.db, "CVE-2026-0005", tier="T0", published=RECENT, title_ko="제품 원격 코드 실행 취약점")
        _add(self.db, "CVE-2026-0006", tier="T3", published=RECENT)
        _add(self.db, "CVE-2026-0007", tier="T1", published="2018-01-01")
        self.db.upsert_cve({"id": "CVE-2026-0007", "last_alert_at": "2026-11-20T00:00:00+09:00"})
        since = (TODAY - datetime.timedelta(days=30)).isoformat()
        rows = self.db.get_translation_priority_candidates(limit=50, since=since, rule=RULE)
        self.assertEqual([r["id"] for r in rows],
                         ["CVE-2026-0004", "CVE-2026-0007", "CVE-2026-0002", "CVE-2026-0006", "CVE-2026-0003"],
                         "T0 → T1 → T2 → T3, 오래된 T2 와 한국어 제목은 없다 — 알림 없이 조용히 들어온 예전 T1(0003)은 "
                         "최근 행 뒤(2026-12 11차), 알림이 나간 예전 T1(0007) · T0 은 그대로 앞")
        self.assertEqual(len(self.db.get_translation_priority_candidates(limit=2, since=since, rule=RULE)), 2)

    def test_priority_query_skips_only_titles_tried_under_this_rule(self):
        t = "Widget allows attackers to read files"
        _add(self.db, "CVE-2026-0010", tier="T0", title=t, ko_tried=t, ko_rule=RULE)
        _add(self.db, "CVE-2026-0011", tier="T0", title=t, ko_tried=t)
        _add(self.db, "CVE-2026-0012", tier="T0", title=t, ko_tried="old title", ko_rule=RULE)
        rows = self.db.get_translation_priority_candidates(limit=50, since=RECENT, rule=RULE)
        self.assertEqual(sorted(r["id"] for r in rows), ["CVE-2026-0011", "CVE-2026-0012"])
        for r in rows:
            self.assertFalse(translation.tried(r["last_alert_state"]))

    def test_regen_query_takes_unchecked_korean_titles_ending_with_the_suffix(self):
        _add(self.db, "CVE-2026-0020", tier="T3", title_ko="Apple macOS 취약점")
        _add(self.db, "CVE-2026-0021", tier="T0", title_ko="Apple iOS 취약점 ")
        _add(self.db, "CVE-2026-0022", tier="T0", title_ko="Apple Safari 취약점", ko_rule=RULE)
        _add(self.db, "CVE-2026-0023", tier="T0", title_ko="Apple Safari 원격 코드 실행")
        _add(self.db, "CVE-2026-0024", tier="T0")
        rows = self.db.get_title_regen_candidates(limit=50, rule=RULE)
        self.assertEqual([r["id"] for r in rows], ["CVE-2026-0021", "CVE-2026-0020"])

    def test_backfill_query_takes_only_rows_to_translate_in_id_order(self):
        _add(self.db, "CVE-2026-0003", title="Widget lets attackers read files")
        _add(self.db, "CVE-2026-0001", title_ko="Widget 파일 읽기 취약점", desc_ko="파일을 읽을 수 있다.")
        _add(self.db, "CVE-2026-0002", title_ko="Widget 파일 읽기 취약점")
        _add(self.db, "CVE-2026-0004", title="Widget flaw", ko_tried="Widget flaw", ko_rule=RULE)
        _add(self.db, "CVE-2026-0005", title="Widget flaw", ko_tried="Widget flaw")
        _add(self.db, "CVE-2026-0006", title_ko="Widget 파일 읽기 취약점", description="", desc_ko="")
        _add(self.db, "CVE-2026-0007", title_ko="Widget 파일 읽기 취약점", description="1.2.3")
        rows = self.db.get_translation_backfill_candidates(limit=10, after="", rule=RULE)
        self.assertEqual([r["id"] for r in rows], ["CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0005"],
                         "제목 원문 · 설명 원문만, 번호 순서로. 모두 한국어 · 지금 규칙으로 쓸 수 없던 제목 · 글자 없는 설명은 빼고")
        for r in rows:
            self.assertTrue(translation.wants(r["last_alert_state"]), r["id"])
            self.assertFalse(translation.tried(r["last_alert_state"]), r["id"])
        self.assertEqual([r["id"] for r in self.db.get_translation_backfill_candidates(
            limit=10, after="CVE-2026-0002", rule=RULE)], ["CVE-2026-0003", "CVE-2026-0005"], "after 다음부터")
        self.assertEqual([r["id"] for r in self.db.get_translation_backfill_candidates(
            limit=1, after="", rule=RULE)], ["CVE-2026-0002"])
        self.assertEqual(set(rows[0]["last_alert_state"]), {"title", "title_ko", "description", "desc_ko", "cwe",
                                                            "affected", "ko_tried", "ko_rule", "tier", "published"},
                         "상태 전체(분석 · 참고 링크)를 받지 않는다")

    def test_queries_return_only_what_translation_needs(self):
        _add(self.db, "CVE-2026-0030", tier="T0", cwe=["CWE-79"], analysis={"impact": "x" * 5000},
             references=["https://example.com"] * 50,
             affected=[{"vendor": "Acme", "product": "Widget"}, {"vendor": "n/a", "product": "n/a"}])
        st = self.db.get_translation_priority_candidates(limit=5, since=RECENT, rule=RULE)[0]["last_alert_state"]
        self.assertEqual(set(st), {"title", "title_ko", "description", "desc_ko", "cwe", "affected",
                                   "ko_tried", "ko_rule", "tier", "published"})
        self.assertEqual(st["cwe"], ["CWE-79"])
        self.assertEqual(st["affected"], [{"vendor": "Acme", "product": "Widget"}, {"vendor": "n/a", "product": "n/a"}])
        self.assertEqual(translation.product_of(st), "Acme Widget")


class TitleRuleTests(unittest.TestCase):

    def test_which_titles_need_work(self):
        self.assertTrue(translation.needs_title({"title": "Widget allows file reads"}))
        self.assertTrue(translation.needs_title({"title": "XSS"}), "짧은 영어 제목도 한국어가 아니다")
        self.assertTrue(translation.needs_title({"title": "CVE-2026-0001", "description": "Widget allows file reads."}))
        self.assertFalse(translation.needs_title({"title": "CVE-2026-0001", "description": "N/A"}), "지을 거리가 없다")
        self.assertTrue(translation.needs_title({"title": "N/A", "description": "Widget allows file reads."}))
        self.assertFalse(translation.needs_title({"title": "Widget", "title_ko": "Widget 파일 읽기 취약점"}))
        self.assertTrue(translation.needs_desc({"description": "Widget allows remote attackers to read files."}))
        self.assertFalse(translation.needs_desc({"description": "Widget allows x", "desc_ko": "파일을 읽을 수 있다."}))

    def test_generic_titles(self):
        for title in ("Apple iOS 및 iPadOS 취약점", "Oracle WebLogic Server 취약점", "Canonical Ubuntu 커널 취약점",
                      "WordPress Popup Maker 플러그인 취약점", "IBM Guardium Data Protection의 여러 취약점",
                      "Apache Tomcat Mapper 컴포넌트의 취약점", "BUG-000187511 - ArcGIS Server 보안 취약점",
                      "커널 취약점", "Dell Secure Connect Gateway 5.0 - 애플리케이션 취약점", "Oracle Access Manager 취약점",
                      "Perforce Helix Authentication Service 취약점", "WordPress File Upload 플러그인 취약점 ",
                      "Oracle Internet Directory 취약점", "Blueimp jQuery-File-Upload 취약점",
                      "KNX Protocol Connection Authorization Option 1 취약점"):
            self.assertTrue(translation.is_generic_title(title), title)
        for title in ("Apache Tomcat 원격 코드 실행 취약점", "WordPress Foo 플러그인 <= 1.0 - SQL Injection 취약점",
                      "DSP Service의 Use After Free 취약점", "IceWarp Mail Server의 Open redirection 취약점",
                      "WordPress Mail Mint 플러그인 <= 1.19.4 - Broken Access Control 취약점",
                      "WordPress 5.5.2 이전 버전의 XSS 취약점", "Microsoft Windows 서비스 거부 취약점",
                      "VMware vCenter Server Out-of-Bounds Write 취약점", "Apple macOS", "", None,
                      "Cisco IOS 보안 기능 우회 취약점", "WordPress Broken Link Checker 플러그인 SSRF 취약점",
                      # 2026-11-29 운영 데이터에서 유형 없는 제목으로 잘못 센 것
                      "AnyDesk 5.4.0 - Unquoted Service Path 취약점",
                      "WordPress LMS 플러그인 <= 1.7.3 - Broken Authentication 취약점",
                      "ZoneMinder - Missing Authorization 취약점", "OpenLDAP slapd assertion failure 취약점",
                      "BioStar VIVID LED DJ IOCTL BS_LED64.sys write-what-where 취약점",
                      "stitionai/devika의 Local File Read 취약점", "Tourism Management System 2.0의 Shell Upload 취약점",
                      "JavaScript Engine 컴포넌트의 Invalid pointer 취약점",
                      "WordPress Product Slider Pro 플러그인 < 3.5.4 - Backdoor 취약점",
                      "Microsoft Windows SMB Credential Reflection 취약점", "Apache Foo Insecure Deserialisation 취약점"):
            self.assertFalse(translation.is_generic_title(title), title)

    def test_title_work(self):
        self.assertEqual(translation.title_work({"title": "Widget flaw allows reads"}), "translate")
        self.assertEqual(translation.title_work({"title": "x", "title_ko": "Apple iOS 취약점"}), "regen")
        self.assertEqual(translation.title_work({"title": "x", "title_ko": "Apple iOS 취약점", "ko_rule": RULE}), "")
        self.assertEqual(translation.title_work({"title": "x", "title_ko": "Apple iOS 권한 상승 취약점"}), "")

    def test_cwe_hint_uses_the_dashboard_names_most_specific_first(self):
        self.assertEqual(translation.cwe_hint(["CWE-79"]), "CWE-79 크로스 사이트 스크립팅")
        self.assertEqual(translation.cwe_hint(["CWE-200", "CWE-89"]), "CWE-89 SQL 인젝션, CWE-200 정보 노출")
        self.assertEqual(translation.cwe_hint(["NVD-CWE-noinfo", "cwe-1321", "CWE-1321"]), "CWE-1321 프로토타입 오염")
        self.assertEqual(translation.cwe_hint(["CWE-99999"]), "CWE-99999")
        self.assertEqual(translation.cwe_hint(["CWE-020", "CWE-20"]), "CWE-20 입력값 검증 미흡", "번호 앞의 0 은 뗀다")
        self.assertEqual(translation.cwe_hint(["CWE-399"]), "CWE-399 자원 관리 오류", "분류 번호의 한국어 이름")
        # 표에 없는 번호 — 화면은 번호만 보이지만, 힌트에는 모델이 유형을 알 수 있게 공식 이름을 준다
        self.assertEqual(translation.cwe_hint(["CWE-5"]), "CWE-5 J2EE Misconfiguration: Data Transmission Without Encryption")
        self.assertEqual(translation.cwe_hint("CWE-79"), "")
        self.assertEqual(translation.cwe_hint(["CWE-79", "CWE-89", "CWE-22"], limit=2).count("CWE-"), 2)

    def test_cwe_names_fall_back_to_ids_when_the_tables_are_missing(self):
        with mock.patch.object(translation, "_JS_DIR", os.path.join(ROOT, "no-such-dir")), \
                mock.patch.object(translation, "_cwe_cache", None):
            self.assertEqual(translation.cwe_hint(["CWE-79"]), "CWE-79")

    def test_product_of(self):
        self.assertEqual(translation.product_of({"affected": [{"vendor": "Apache Software Foundation",
                                                               "product": "Apache Tomcat"}]}), "Apache Tomcat")
        self.assertEqual(translation.product_of({"affected": [{"vendor": "n/a", "product": "n/a"},
                                                              {"vendor": "Ivanti", "product": "Sentry"}]}), "Ivanti Sentry")
        self.assertEqual(translation.product_of({"affected": [None, "x"]}), "")

    def test_review(self):
        item = {"key": "Widget flaw", "need_title": True, "regen": False, "need_desc": True}
        self.assertEqual(translation.review(item, ("Widget 파일 읽기 취약점", "파일을 읽을 수 있다.")),
                         {"title_ko": "Widget 파일 읽기 취약점", "desc_ko": "파일을 읽을 수 있다.", "ko_rule": RULE})
        self.assertEqual(translation.review(item, ("Widget flaw", "")),
                         {"ko_rule": RULE, "ko_tried": "Widget flaw"})
        self.assertEqual(translation.review(item, ("Widget 취약점", "파일을 읽을 수 있다.")),
                         {"title_ko": "Widget 취약점", "desc_ko": "파일을 읽을 수 있다.", "ko_rule": RULE},
                         "번역할 때는 유형 없는 한국어 제목도 영어보다 낫다")
        regen = dict(item, regen=True, need_desc=False)
        self.assertEqual(translation.review(regen, ("Widget 취약점", "새 설명")),
                         {"ko_rule": RULE, "ko_tried": "Widget flaw"})
        self.assertEqual(translation.review(dict(item, need_title=False), ("다른 제목", "파일을 읽을 수 있다.")),
                         {"desc_ko": "파일을 읽을 수 있다.", "ko_rule": RULE}, "한국어 제목은 답으로 바꾸지 않는다")

    def test_product_part(self):
        cases = {"Apple iOS 및 iPadOS 취약점": "Apple iOS 및 iPadOS",
                 "Apache Tomcat Mapper 컴포넌트의 취약점": "Apache Tomcat Mapper 컴포넌트",
                 "Talend ESB Runtime 5.1 ~ 7.3.1-R2021-09 버전의 보안 취약점": "Talend ESB Runtime 5.1 ~ 7.3.1-R2021-09 버전",
                 "HCL BigFix Service Management의 다수 보안 취약점": "HCL BigFix Service Management",
                 "IBM Guardium Data Protection의 여러 취약점": "IBM Guardium Data Protection",
                 "Oracle Java SE RMI 관련 취약점": "Oracle Java SE RMI",
                 "Node.js 보안 취약점": "Node.js",
                 "Canonical Ubuntu 커널 취약점": "Canonical Ubuntu 커널",
                 "VMware Workspace One Access 및 관련 제품 취약점": "VMware Workspace One Access 및 관련 제품",
                 "Zyxel GS1900-24E 펌웨어 취약점": "Zyxel GS1900-24E 펌웨어",
                 "WordPress File Upload 플러그인 취약점 ": "WordPress File Upload 플러그인",
                 "Control Web Panel (CWP) 0.9.8.1209 이전 버전의 취약점": "Control Web Panel (CWP) 0.9.8.1209 이전 버전",
                 "Apple macOS": "", "": "", None: ""}
        for title, want in cases.items():
            self.assertEqual(translation.product_part(title), want, title)

    def test_compose_title_keeps_the_product_words_and_takes_only_the_type(self):
        item = translation.make_item("CVE-1", {"title": "Ivanti Sentry vulnerability", "title_ko": "Ivanti Sentry 취약점",
                                               "affected": [{"vendor": "ivanti", "product": "Sentry"}]})
        self.assertTrue(translation.asks_type(item))
        self.assertEqual(item["base"], "Ivanti Sentry")
        want = "Ivanti Sentry OS 커맨드 인젝션 취약점"
        for answer in ("OS 커맨드 인젝션", " 'OS 커맨드 인젝션 취약점'. ", "ivanti Sentry OS 커맨드 인젝션 취약점",
                       "Ivanti Sentry의 OS 커맨드 인젝션", "Sentry OS 커맨드 인젝션", "Ivanti Sentry: OS 커맨드 인젝션"):
            self.assertEqual(translation.compose_title(item, answer), want, answer)
        for answer in ("", "취약점", "Ivanti Sentry", "Ivanti Sentry 취약점", "x" * (translation.TYPE_MAX + 1), None):
            self.assertEqual(translation.compose_title(item, answer), "", repr(answer))
        sql = translation.make_item("CVE-2", {"title_ko": "Microsoft SQL Server 취약점",
                                              "affected": [{"vendor": "Microsoft", "product": "SQL Server"}]})
        self.assertEqual(translation.compose_title(sql, "SQL 인젝션"), "Microsoft SQL Server SQL 인젝션 취약점",
                         "제품 이름의 낱말 하나('SQL')는 떼지 않는다")
        self.assertEqual(translation.compose_title(sql, "SQL Server SQL 인젝션"), "Microsoft SQL Server SQL 인젝션 취약점")
        nginx = translation.make_item("CVE-3", {"title_ko": "NGINX ngx_http_v2_module 취약점",
                                                "affected": [{"vendor": "F5", "product": "NGINX Plus"},
                                                             {"vendor": "F5", "product": "NGINX Open Source"}]})
        self.assertEqual(translation.compose_title(nginx, "F5 NGINX Plus 힙 버퍼 오버플로우"),
                         "NGINX ngx_http_v2_module 힙 버퍼 오버플로우 취약점")
        for answer in ("F5 NGINX Plus ngx_http_v2_module 힙 버퍼 오버플로우", "ngx_http_v2_module 힙 버퍼 오버플로우"):
            self.assertEqual(translation.compose_title(nginx, answer), "NGINX ngx_http_v2_module 힙 버퍼 오버플로우 취약점",
                             "부품 이름이 다시 오면 뗀다")
        bigip = translation.make_item("CVE-6", {"title_ko": "BIG-IP APM OAuth 취약점",
                                                "affected": [{"vendor": "F5", "product": "BIG-IP"}]})
        self.assertEqual(translation.compose_title(bigip, "F5 BIG-IP APM OAuth 힙 버퍼 오버플로"),
                         "BIG-IP APM OAuth 힙 버퍼 오버플로 취약점")
        self.assertEqual(translation.compose_title(sql, "Server-Side Request Forgery"),
                         "Microsoft SQL Server Server-Side Request Forgery 취약점",
                         "제품 이름의 낱말 하나('Server')나 하이픈으로 이어진 말은 떼지 않는다")
        self.assertFalse(translation.asks_type(translation.make_item("CVE-4", {"title": "Widget flaw allows reads"})))
        self.assertFalse(translation.asks_type(translation.make_item("CVE-5", {"title_ko": "Apple macOS 취약점",
                                                                              "ko_rule": RULE})), "이미 본 제목")

    def test_review_of_a_type_answer(self):
        item = translation.make_item("CVE-1", {"title": "Apple macOS vulnerability", "title_ko": "Apple macOS 취약점"})
        self.assertEqual(translation.review(item, ("권한 상승", "")),
                         {"title_ko": "Apple macOS 권한 상승 취약점", "ko_rule": RULE})
        for bad in ("보안", "", "Apple macOS"):
            self.assertEqual(translation.review(item, (bad, "")), {"ko_rule": RULE, "ko_tried": "Apple macOS vulnerability"},
                             bad)
        en = translation.make_item("CVE-2", {"title": "Apple macOS vulnerability", "title_ko": "Apple macOS 취약점",
                                             "description": "A logic issue lets a malicious app gain root privileges."})
        self.assertEqual(translation.review(en, ("권한 상승", "악성 앱이 root 권한을 얻을 수 있다.")),
                         {"title_ko": "Apple macOS 권한 상승 취약점", "desc_ko": "악성 앱이 root 권한을 얻을 수 있다.",
                          "ko_rule": RULE})

    def test_type_prompt(self):
        item = translation.make_item("CVE-1", {"title": "Apple iOS and iPadOS\nvulnerability",
                                               "title_ko": "Apple iOS 및 iPadOS 취약점", "cwe": ["CWE-787"],
                                               "description": "Processing a crafted image may lead to code execution.",
                                               "desc_ko": "조작한 이미지를 처리하면 코드가 실행될 수 있다."})
        prompt, key = translation.prompt_for([item, item])
        self.assertEqual(key, "type_ko")
        self.assertIn('[{"n":1,"type_ko":"...","desc_ko":"..."},...]', prompt)
        self.assertIn("1. Title: Apple iOS 및 iPadOS 취약점 / Original: Apple iOS and iPadOS vulnerability / CWE: CWE-787",
                      prompt)
        self.assertIn("Do not write product, vendor, component or version names", prompt)
        self.assertNotIn("Product:", prompt)
        self.assertNotIn("Desc needed", prompt, "한국어 설명이 있으면 설명은 묻지 않는다")
        en = translation.make_item("CVE-2", {"title_ko": "Apple macOS 취약점",
                                             "description": "A logic issue lets a malicious app gain root privileges."})
        prompt, _ = translation.prompt_for([en])
        self.assertIn("/ Desc needed", prompt)
        self.assertIn('desc_ko: only where the line ends with "Desc needed"', prompt)
        self.assertEqual(translation.prompt_for([translation.make_item("CVE-3", {"title": "Widget flaw allows reads"})])[1],
                         "title_ko")

    def test_prompts_keep_the_json_format_and_one_line_per_cve(self):
        item = translation.make_item("CVE-2026-1", {"title": "Widget\nflaw", "description": "Line one.\n\nLine two.",
                                                     "cwe": ["CWE-22"]})
        prompt = translation.batch_prompt([item, item])
        self.assertIn('[{"n":1,"title_ko":"...","desc_ko":"..."},...]', prompt)
        self.assertIn("1. Title: Widget flaw / CWE: CWE-22 경로 탐색 / Desc: Line one. Line two.", prompt)
        self.assertIn("2. Title: Widget flaw", prompt)
        self.assertIn("Name the vulnerability type in the title", prompt)

    def test_translation_does_not_use_the_analysis_models(self):
        self.assertEqual([m for m, _k in config.TRANSLATION_MODELS], ["gemma-4-31b-it", "gemma-4-26b-a4b-it"])
        self.assertFalse({k for _m, k in config.TRANSLATION_MODELS} & {k for _m, k in config.ANALYSIS_MODELS},
                         "번역이 분석 모델의 하루 한도를 함께 쓰면 분석이 밀린다")


class BatchAnswerTests(unittest.TestCase):
    """translation.parse_batch_answer — 깨진 응답에서도 온전한 항목은 건진다."""

    OK = ('[{"n":1,"title_ko":"가 취약점","desc_ko":"가"},{"n":2,"title_ko":"나 취약점","desc_ko":"나"},'
          '{"n":3,"title_ko":"다 취약점","desc_ko":"다"}]')
    ALL = {1: ("가 취약점", "가"), 2: ("나 취약점", "나"), 3: ("다 취약점", "다")}

    def parse(self, text, size=3):
        return translation.parse_batch_answer(text, size)

    def test_whole_answers_in_any_wrapping(self):
        for text in (self.OK, f"```json\n{self.OK}\n```", f"Here is the JSON:\n{self.OK}\nDone.",
                     '{"results": ' + self.OK + "}", f"[Korean Title] 형식으로 답합니다.\n{self.OK}"):
            self.assertEqual(self.parse(text), self.ALL, text[:40])

    def test_broken_answers_keep_the_complete_items(self):
        cut = self.OK[:self.OK.index('{"n":3') + 20]
        self.assertEqual(self.parse(cut), {1: self.ALL[1], 2: self.ALL[2]}, "잘린 응답")
        bad = self.OK.replace('"나 취약점"', '"나 "따옴표" 취약점"')
        self.assertEqual(self.parse(bad), {1: self.ALL[1], 3: self.ALL[3]}, "가운데 하나만 깨짐")
        self.assertEqual(self.parse(self.OK[1:-1].replace("},{", "}\n{")), self.ALL, "배열 없이 객체만")
        self.assertEqual(self.parse(self.OK.replace("},{", "}{")), self.ALL, "쉼표 빠짐")

    def test_numbers(self):
        zero = self.OK.replace('"n":1', '"n":0').replace('"n":2', '"n":1').replace('"n":3', '"n":2')
        self.assertEqual(self.parse(zero), self.ALL, "0부터 센 번호")
        self.assertEqual(self.parse(self.OK.replace('"n":1', '"n":"1."')), self.ALL, "문자로 쓴 번호")
        no_n = self.OK.replace('"n":1,', "").replace('"n":2,', "").replace('"n":3,', "")
        self.assertEqual(self.parse(no_n), self.ALL, "번호 없이 수가 같으면 순서로")
        self.assertEqual(self.parse(no_n.replace(',{"title_ko":"다 취약점","desc_ko":"다"}', "")), {},
                         "번호 없이 하나가 빠지면 어느 답이 어느 CVE 것인지 모른다")
        self.assertEqual(self.parse('[{"n":1,"title_ko":"첫 답","desc_ko":"a"},{"n":1,"title_ko":"둘째","desc_ko":"b"}]'),
                         {1: ("첫 답", "a")})
        self.assertEqual(self.parse('[{"n":7,"title_ko":"범위 밖","desc_ko":"x"}]'), {})

    def test_nothing_usable(self):
        for text in ("", "Sorry, I can't help with that.", '[{"n":1,"title_ko":"","desc_ko":""}]', "[1, 2, 3]", None):
            self.assertEqual(self.parse(text), {}, repr(text))

    def test_type_answers(self):
        text = '[{"n":1,"type_ko":"원격 코드 실행","desc_ko":""},{"n":2,"title_ko":"Apple macOS 권한 상승 취약점","desc_ko":""}]'
        self.assertEqual(translation.parse_batch_answer(text, 2, "type_ko"),
                         {1: ("원격 코드 실행", ""), 2: ("Apple macOS 권한 상승 취약점", "")},
                         "제목으로 답한 항목도 읽는다 — compose_title 이 유형만 남긴다")
        self.assertEqual(translation.parse_batch_answer('{"n":1,"type_ko":"XSS"} {"n":2,"type_ko":"SSRF"}', 2, "type_ko"),
                         {1: ("XSS", ""), 2: ("SSRF", "")}, "배열 없이 객체만")
        self.assertEqual(translation.parse_batch_answer('[{"n":1,"type_ko":"XSS","desc_ko":""}]', 1), {},
                         "번역 묶음은 type_ko 를 읽지 않는다")


class AnswerParsingTests(unittest.TestCase):
    """모델 응답 → 답한 항목만. 읽을 것이 하나도 없으면 (None, 'parse')."""

    def setUp(self):
        for p in (mock.patch.object(rate_limit_manager, "check_and_wait", return_value=True),):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, main, "gemini_client", main.gemini_client)

    def reply(self, text):
        main.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(
            generate_content=lambda **kw: types.SimpleNamespace(text=text, usage_metadata=None)))

    def test_batch_answer_without_numbers_is_matched_by_order(self):
        chunk = [{"id": "A", "title": "a", "description": ""}, {"id": "B", "title": "b", "description": ""}]
        self.reply('```json\n[{"title_ko": "가 취약점", "desc_ko": "가"}, {"title_ko": "나 취약점", "desc_ko": "나"}]\n```')
        out, reason = main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1)
        self.assertEqual((out, reason), ({"A": ("가 취약점", "가"), "B": ("나 취약점", "나")}, "ok"))

    def test_batch_answer_keeps_only_answered_items(self):
        chunk = [{"id": "A", "title": "a", "description": ""}, {"id": "B", "title": "b", "description": ""}]
        self.reply('[{"n": 2, "title_ko": "나 취약점", "desc_ko": ""}, {"n": "x"}]')
        out, reason = main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1)
        self.assertEqual((out, reason), ({"B": ("나 취약점", "")}, "ok"))
        self.reply('[{"n": 1, "title_ko": "", "desc_ko": ""}]')
        self.assertEqual(main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1), (None, "parse"))

    def test_broken_batch_answer_keeps_what_it_can(self):
        chunk = [{"id": c, "title": c, "description": ""} for c in "ABC"]
        self.reply('[{"n":1,"title_ko":"가 취약점","desc_ko":"가"},{"n":2,"title_ko":"나 "취약점","desc_ko":"나"},'
                   '{"n":3,"title_ko":"다 취약')
        self.assertEqual(main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1),
                         ({"A": ("가 취약점", "가")}, "ok"))

    def test_type_answer_is_read_with_its_key(self):
        chunk = [{"id": "A"}, {"id": "B"}]
        self.reply('[{"n":1,"type_ko":"XSS","desc_ko":""},{"n":2,"type_ko":"SSRF","desc_ko":""}]')
        self.assertEqual(main._translate_chunk_with(chunk, "p", "m", "gemma_31b", 1, "type_ko"),
                         ({"A": ("XSS", ""), "B": ("SSRF", "")}, "ok"))

    def answer_with(self, response):
        main.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(
            generate_content=lambda **kw: response))

    def empty_reason(self, response):
        """빈 답이면 (None, 'empty') 이고 경고 한 줄에 까닭이 적힌다 — 그 줄을 돌려준다."""
        self.answer_with(response)
        with mock.patch.object(main.logger, "warning") as warn:
            got = main._translate_chunk_with([{"id": "A"}], "p", "gemma-4-26b-a4b-it", "gemma_26b", 1)
        self.assertEqual(got, (None, "empty"))
        lines = [c.args[0] for c in warn.call_args_list if "빈 답" in c.args[0]]
        self.assertEqual(len(lines), 1)
        return lines[0]

    def test_empty_answer_is_told_apart_with_why_it_was_empty(self):
        name = types.SimpleNamespace
        line = self.empty_reason(name(
            text=None, prompt_feedback=None,
            candidates=[name(finish_reason=name(name="MAX_TOKENS"), finish_message=None, safety_ratings=None,
                             content=name(parts=[name(thought=True, text="…", function_call=None)]))],
            usage_metadata=name(prompt_token_count=812, candidates_token_count=0, thoughts_token_count=3072)))
        self.assertIn("gemma-4-26b-a4b-it", line)
        for want in ("후보 1개", "끝난 이유 MAX_TOKENS", "조각 생각 1", "토큰 입력 812 · 출력 0 · 생각 3072"):
            self.assertIn(want, line)
        line = self.empty_reason(name(text=None, candidates=[], usage_metadata=None,
                                      prompt_feedback=name(block_reason=name(name="PROHIBITED_CONTENT"),
                                                           block_reason_message=None)))
        self.assertIn("입력 차단 PROHIBITED_CONTENT", line)
        self.assertIn("후보 0개", line)
        line = self.empty_reason(name(
            text=" \n", prompt_feedback=None, usage_metadata=None,
            candidates=[name(finish_reason=name(name="SAFETY"), finish_message=None, content=None,
                             safety_ratings=[name(category=name(name="HARM_CATEGORY_HARASSMENT"), blocked=True),
                                             name(category=name(name="HARM_CATEGORY_HATE_SPEECH"), blocked=False)])]))
        self.assertIn("끝난 이유 SAFETY", line)
        self.assertIn("안전 차단 HARM_CATEGORY_HARASSMENT", line)
        self.assertNotIn("HATE_SPEECH", line)
        self.assertIn("조각 없음", line)

    @unittest.skipUnless(getattr(main.types, "__file__", None), "google-genai 가 없다(빈 껍데기)")
    def test_empty_answer_from_the_real_sdk_response(self):
        t = main.types
        response = t.GenerateContentResponse(
            candidates=[t.Candidate(finish_reason=t.FinishReason.MAX_TOKENS,
                                    content=t.Content(role="model", parts=[t.Part(text="생각만 했다", thought=True)]))],
            usage_metadata=t.GenerateContentResponseUsageMetadata(prompt_token_count=900, candidates_token_count=0,
                                                                  thoughts_token_count=3072))
        line = self.empty_reason(response)
        for want in ("끝난 이유 MAX_TOKENS", "조각 생각 1", "생각 3072"):
            self.assertIn(want, line)

    @unittest.skipUnless(getattr(main.types, "__file__", None), "google-genai 가 없다(빈 껍데기)")
    def test_translation_requests_turn_thinking_off(self):
        seen = []

        def generate(model, contents, config=None):
            seen.append(config)
            return types.SimpleNamespace(text='[{"n":1,"title_ko":"가 취약점","desc_ko":"가"}]', usage_metadata=None)

        main.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=generate))
        self.assertEqual(main._translate_chunk_with([{"id": "A"}], "p", "gemma-4-31b-it", "gemma_31b", 1)[1], "ok")
        self.assertEqual(seen[0].thinking_config.thinking_level, main.types.ThinkingLevel.MINIMAL,
                         "번역 · 요약은 생각을 끈다 — 켜 두면 생각이 출력 한도를 다 써서 빈 답이 온다(2026-12 운영)")
        self.assertEqual(seen[0].max_output_tokens, 3072)

    @unittest.skipUnless(getattr(main.types, "__file__", None), "google-genai 가 없다(빈 껍데기)")
    def test_a_model_that_refuses_the_thinking_setting_gets_the_request_again_without_it(self):
        self.addCleanup(setattr, main, "_TR_THINKING", main._TR_THINKING)
        seen = []

        def generate(model, contents, config=None):
            seen.append(config.thinking_config)
            if config.thinking_config is not None:
                raise RuntimeError("400 INVALID_ARGUMENT. Thinking level is not supported for this model.")
            return types.SimpleNamespace(text='[{"n":1,"title_ko":"가 취약점","desc_ko":"가"}]', usage_metadata=None)

        main.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=generate))
        self.assertEqual(main._translate_chunk_with([{"id": "A"}], "p", "gemma-4-31b-it", "gemma_31b", 1),
                         ({"A": ("가 취약점", "가")}, "ok"))
        self.assertIsNone(main._TR_THINKING, "이 실행 동안은 설정 없이 보낸다")
        self.assertEqual(len(seen), 2)
        self.assertIsNone(seen[1])
        main._translate_chunk_with([{"id": "B"}], "p", "gemma-4-31b-it", "gemma_31b", 1)
        self.assertEqual(len(seen), 3, "다음 요청은 처음부터 설정 없이 — 거절을 다시 겪지 않는다")

        def other_400(model, contents, config=None):
            raise RuntimeError("400 INVALID_ARGUMENT. Request contains an invalid argument.")

        main._TR_THINKING = main._thinking_off()
        main.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=other_400))
        self.assertEqual(main._translate_chunk_with([{"id": "C"}], "p", "m", "gemma_31b", 1), (None, "other"))
        self.assertIsNotNone(main._TR_THINKING, "생각 설정과 상관없는 400 은 설정을 끄지 않는다")

    @unittest.skipUnless(getattr(main.types, "__file__", None), "google-genai 가 없다(빈 껍데기)")
    def test_ai_analysis_requests_use_their_own_thinking_settings(self):
        """번역의 생각 끄기(minimal)는 AI 분석에 닿지 않는다 — 분석은 모델별 분석 설정(16차: 두 모델 medium · 출력 8,192)."""
        import analyzer
        seen = []

        def generate(model, contents, config=None):
            seen.append(config)
            return types.SimpleNamespace(text='{"root_cause":"a","attack_steps":[{"tactic":"Initial Access",'
                                              '"technique":"T1190","description":"b"}],"impact":"c","mitigation":["d"]}',
                                         usage_metadata=None)

        an = analyzer.Analyzer()
        an.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=generate))
        with mock.patch.object(analyzer.rate_limit_manager, "is_rpd_exhausted", return_value=False):
            self.assertIsNotNone(an._analyze_with_gemini({"id": "CVE-1"}, "p", "gemini-3.5-flash-lite", "gemini_35"))
            self.assertIsNotNone(an._analyze_with_gemini({"id": "CVE-1"}, "p", "gemini-3.1-flash-lite", "gemini_31"))
        self.assertEqual([(cfg.thinking_config.thinking_level, cfg.max_output_tokens) for cfg in seen],
                         [(main.types.ThinkingLevel.MEDIUM, 8192)] * 2)

    def test_text_that_is_not_empty_but_unreadable_is_still_a_broken_answer(self):
        self.reply("Sorry, I can't help with that.")
        self.assertEqual(main._translate_chunk_with([{"id": "A"}], "p", "m", "gemma_31b", 1), (None, "parse"))


class BackfillPassTests(unittest.TestCase):
    """maintenance backfill-translations — 한 번 돌아 아무것도 바뀌지 않으면(한글화 0 · 이어 볼 위치 그대로) 멈춘다."""

    def test_passes_stop_when_nothing_moves(self):
        import backfill_translations as bt
        db = _db()
        self.addCleanup(setattr, pstate, "_DB_HANDLE", None)
        calls = []
        with mock.patch.object(bt, "create_store", return_value=db), \
                mock.patch.object(bt.bulk, "translate_tracked", side_effect=lambda _db, _d: calls.append(1) or 0), \
                mock.patch.object(bt.bulk, "_translation_exhausted", return_value=False):
            self.assertEqual(bt.run(), 0)
        self.assertEqual(len(calls), 1)

    def test_passes_go_on_while_titles_are_rewritten(self):
        import backfill_translations as bt
        db = _db()
        self.addCleanup(setattr, pstate, "_DB_HANDLE", None)
        calls = []
        with mock.patch.object(bt, "create_store", return_value=db), \
                mock.patch.object(bt.bulk, "translate_tracked", side_effect=lambda _db, _d: calls.append(1) or 60), \
                mock.patch.object(bt.bulk, "_translation_exhausted", return_value=False):
            bt.run()
        self.assertEqual(len(calls), bt.PASSES)


if __name__ == "__main__":
    unittest.main()
