"""AI 분석 10차 — 근거를 넣은 지시문 · ATT&CK 표로 검증 · 근거가 바뀌면 · 예전 판이면 다시 만들기 (DECISIONS 2026-12-08)

- 공격 단계: 없는 번호 · 폐기 번호는 지우고 대체 번호는 바꾸며, 단계 전술과 어긋난 기법은 번호만 지운다(설명은 남긴다).
- 대응 방안: 입력에 없는 버전 숫자가 든 항목은 뺀다(링크 안 숫자 · 퍼센트 · CVSS 점수는 보지 않는다).
- 실제 악용 근거가 있을 때만 악용 현황 칸을 둔다(13차 — 예전 분석의 시나리오 첫 줄은 export 때 칸으로 옮긴다).
- 13차: 노출 확인 · 탐지 방법 칸, 탐지 룰 항목은 대응 방안에서 탐지 방법으로, 근거 없는 지원 종료(EOL) 주장은 뺀다.
- 근거 트리거가 새로 켜지면 분석에 stale 을 달고, 리포트 보강이 '근거 바뀜 → 예전 판(KEV → T0 → T1)' 순서로 다시 만든다.
"""
import datetime
import inspect
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from collections import Counter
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

try:
    from google import genai as _real_genai  # noqa: F401
except ImportError:
    class _Any:
        def __init__(self, *a, **k):
            pass

        def __call__(self, *a, **k):
            return _Any()

        def __getattr__(self, name):
            return _Any()
    _genai = types.ModuleType("google.genai")
    _gtypes = types.ModuleType("google.genai.types")
    _gtypes.__getattr__ = lambda name: _Any
    _genai.types = _gtypes
    _genai.Client = _Any
    try:
        import google
    except ImportError:
        google = types.ModuleType("google")
        google.__path__ = []
        sys.modules["google"] = google
    google.genai = _genai
    sys.modules["google.genai"] = _genai
    sys.modules["google.genai.types"] = _gtypes

import analysis_check as ac  # noqa: E402
import analysis_trial  # noqa: E402
import analyzer  # noqa: E402
import lifecycle_facts  # noqa: E402
import main  # noqa: E402
import pipeline  # noqa: E402
import report  # noqa: E402
import risk  # noqa: E402
import turso_schema  # noqa: E402
from store.base import SITE_DAYS, StoreError  # noqa: E402
from store.turso_store import TursoStore  # noqa: E402

T = ac.table()


def step(tactic, technique="", description="설명", inferred=False, name=""):
    return {"tactic": tactic, "technique": technique, "technique_name": name,
            "description": description, "inferred": inferred}


class AttackTableTests(unittest.TestCase):
    def test_committed_table_loads(self):
        self.assertIsNotNone(T)
        self.assertEqual(T.techniques["T1190"]["name"], "Exploit Public-Facing Application")
        self.assertEqual(set(ac.TACTIC_KO), set(T.tactics), "전술마다 한국어 이름이 있다")

    def test_tactic_names_in_many_spellings(self):
        for label, want in [("Initial Access", ("initial-access",)), ("initial-access", ("initial-access",)),
                            ("초기 접근", ("initial-access",)), ("초기 접근(Initial Access)", ("initial-access",)),
                            ("**권한상승(Privilege Escalation)**", ("privilege-escalation",)),
                            ("Command and Control", ("command-and-control",)), ("C2", ("command-and-control",)),
                            ("발견(Discovery)", ("discovery",)), ("Stealth", ("stealth",)),
                            ("Defense Evasion", ("stealth", "defense-impairment")),
                            ("방어 회피(Defense Evasion)", ("stealth", "defense-impairment"))]:
            self.assertEqual(T.tactic_of(label), want, label)
        for label in ("", "User Interaction", "사용자 상호작용", "Authentication Bypass"):
            self.assertEqual(T.tactic_of(label), (), label)

    def test_sub_technique_shows_parent_name(self):
        self.assertEqual(T.display_name("T1059.001"), "Command and Scripting Interpreter: PowerShell")
        self.assertEqual(T.display_name("T1068"), "Exploitation for Privilege Escalation")


class StepTests(unittest.TestCase):
    def check(self, steps):
        stats = Counter()
        return ac.check_steps(steps, T, stats), stats

    def test_valid_technique_keeps_official_name(self):
        out, stats = self.check([step("Initial Access", "t1190", name="Exploitation of Remote Services")])
        self.assertEqual(out, [{"label": "초기 접근(Initial Access)", "text": "설명", "technique": "T1190", "inferred": False}])
        self.assertEqual((stats["기법"], stats["이름 고침"]), (1, 1), "모델이 적은 이름은 쓰지 않는다")

    def test_mismatched_tactic_drops_only_the_technique(self):
        """Q2 (가) — 영향 단계에 권한 상승 기법(T1068): 번호만 지우고 단계 설명은 남긴다."""
        out, stats = self.check([step("Impact", "T1068", "시스템을 장악한다", inferred=True)])
        self.assertEqual(out, [{"label": "영향(Impact)", "text": "시스템을 장악한다", "technique": "", "inferred": True}])
        self.assertEqual(stats["지움: 전술 어긋남"], 1)

    def test_unknown_and_retired_ids_are_dropped_revoked_replaced(self):
        out, stats = self.check([step("Initial Access", "T9999"), step("Command and Control", "T1043"),
                                 step("Execution", "T1086")])
        self.assertEqual([s["technique"] for s in out], ["", "", "T1059.001"])
        self.assertEqual((stats["지움: 없는 번호"], stats["지움: 폐기 번호"], stats["대체 번호로"]), (1, 1, 1))

    def test_revoked_replacement_must_still_fit_the_tactic(self):
        # T1086(PowerShell) → T1059.001 은 실행 전술 — 영향 단계에는 맞지 않는다
        out, stats = self.check([step("Impact", "T1086")])
        self.assertEqual(out[0]["technique"], "")
        self.assertEqual((stats["대체 번호로"], stats["지움: 전술 어긋남"]), (1, 1))

    def test_old_defense_evasion_label_takes_the_techniques_new_tactic(self):
        out, _ = self.check([step("Defense Evasion", "T1027"), step("Defense Evasion")])
        self.assertEqual(out[0]["label"], "은닉(Stealth)")
        self.assertEqual(out[1]["label"], "은닉(Stealth) · 방어 무력화(Defense Impairment)", "기법이 없으면 둘 다")

    def test_unknown_tactic_drops_technique_keeps_label(self):
        out, stats = self.check([step("User Interaction", "T1204")])
        self.assertEqual(out, [{"label": "User Interaction", "text": "설명", "technique": "", "inferred": False}])
        self.assertEqual(stats["지움: 모르는 전술"], 1)

    def test_inferred_mark_moves_out_of_the_text_and_steps_are_capped(self):
        out, stats = self.check([step("Execution", "T1059", "[추정] 명령을 실행한다.")] +
                                [step("Impact", "T1486")] * 4 + ["깨짐", step("Impact", description=" ")])
        self.assertEqual(out[0]["text"], "명령을 실행한다")
        self.assertTrue(out[0]["inferred"])
        self.assertEqual(len(out), ac.MAX_STEPS)
        self.assertEqual(stats["단계 넘침"], 3)

    def test_compose_keeps_the_screen_format(self):
        out, _ = self.check([step("Initial Access", "T1190", "요청을 보낸다", inferred=False),
                             step("Execution", "T1059.004", "셸 명령을 실행한다.", inferred=True),
                             step("Impact", "T1068", "장악한다", inferred=True)])
        text = ac.compose_scenario(out, T)
        self.assertEqual(text.split("\n"), [
            "MITRE ATT&CK 기반 공격 흐름:",
            "**초기 접근(Initial Access)** – 요청을 보낸다 (T1190: Exploit Public-Facing Application).",
            "**실행(Execution)** – 셸 명령을 실행한다 (T1059.004: Command and Scripting Interpreter: Unix Shell). [추정]",
            "**영향(Impact)** – 장악한다. [추정]",
        ])


class ImpactMeaningTests(unittest.TestCase):
    """전술은 맞지만 뜻이 안 맞는 영향 기법 — 단계 설명이 그 효과를 말하지 않으면 번호만 지운다(2026-12-08 운영 첫 결과)."""

    def check(self, technique, text):
        stats = Counter()
        out = ac.check_steps([step("Impact", technique, text)], T, stats)
        return out[0]["technique"], stats["지움: 설명과 안 맞는 영향 기법"]

    def test_code_execution_is_not_a_denial_of_service(self):
        self.assertEqual(self.check("T1499", "원격 공격자가 임의 코드를 실행하여 시스템에 영향을 줄 수 있습니다"), ("", 1))
        self.assertEqual(self.check("T1499", "조작된 요청으로 서비스 거부(DoS) 상태를 유발합니다"), ("T1499", 0))
        self.assertEqual(self.check("T1499.004", "애플리케이션이 크래시되어 서비스가 중단된다"), ("T1499.004", 0))

    def test_the_cia_triad_alone_is_not_an_effect(self):
        self.assertEqual(self.check("T1565", "SQL Injection을 통해 데이터베이스의 기밀성, 무결성, 가용성에 영향을 줄 수 있다"), ("", 1))
        self.assertEqual(self.check("T1565", "설정 파일을 변조해 인증을 우회한다"), ("T1565", 0))
        self.assertEqual(self.check("T1486", "시스템을 완전히 장악한다"), ("", 1))
        self.assertEqual(self.check("T1486", "랜섬웨어로 파일을 암호화한다"), ("T1486", 0))
        self.assertEqual(self.check("T1485", "데이터를 삭제해 서비스를 망가뜨린다"), ("T1485", 0))

    def test_edges_found_in_production_analyses(self):
        self.assertEqual(self.check("T1499", "조작된 패킷으로 DoS를 유발한다"), ("T1499", 0), "한글 조사가 붙은 DoS")
        self.assertEqual(self.check("T1499", "악성 스크립트를 다운로드하고 실행하여 장비를 장악한다"), ("", 1), "다운로드는 다운이 아니다")
        self.assertEqual(self.check("T1499", "서버가 다운되어 응답하지 않는다"), ("T1499", 0))
        self.assertEqual(self.check("T1489", "웹 서비스에 원격 코드를 실행한다"), ("", 1), "'서비스' 만으로는 서비스 중지가 아니다")
        self.assertEqual(self.check("T1489", "서비스를 완전히 중단시킬 수 있다"), ("T1489", 0))
        self.assertEqual(self.check("T1531", "계정 탈취와 같은 비인가 작업을 수행한다"), ("", 1), "계정 탈취는 계정 접근 제거가 아니다")
        self.assertEqual(self.check("T1531", "인증 없이 사용자 계정을 제거한다"), ("T1531", 0))
        self.assertEqual(self.check("T1531", "관리자 계정이 강제로 삭제된다"), ("T1531", 0))
        self.assertEqual(self.check("T1531", "피해자의 계정 정보가 수정되거나 비밀번호가 변경되어 계정을 잃는다"), ("T1531", 0),
                         "자격 증명 변경은 ATT&CK T1531 에 든다")
        self.assertEqual(self.check("T1531", "사용자 자격 증명(비밀번호)을 변경하여 계정을 탈취한다"), ("T1531", 0))
        self.assertEqual(self.check("T1489", "서비스 장애를 유발한다"), ("T1489", 0))

    def test_techniques_without_a_hint_and_other_tactics_are_left_alone(self):
        self.assertEqual(self.check("T1667", "메일을 대량으로 보낸다"), ("T1667", 0), "말 목록에 없는 영향 기법은 보지 않는다")
        stats = Counter()
        out = ac.check_steps([step("Execution", "T1059", "시스템에 영향을 준다")], T, stats)
        self.assertEqual((out[0]["technique"], stats["지움: 설명과 안 맞는 영향 기법"]), ("T1059", 0))


class KoreanTermsTests(unittest.TestCase):
    def test_english_due_date_phrase_becomes_korean_with_the_right_particle(self):
        self.assertEqual(ac.korean_terms("U.S. federal remediation due date는 2022-06-22입니다."),
                         "미 연방기관 대응 기한은 2022-06-22입니다.")
        self.assertEqual(ac.korean_terms("CISA KEV Remediation Due Date(2022-06-22)를 준수해야 합니다."),
                         "미 연방기관 대응 기한(2022-06-22)을 준수해야 합니다.")
        self.assertEqual(ac.korean_terms("remediation due date까지"), "미 연방기관 대응 기한까지")
        self.assertEqual(ac.korean_terms("미국 연방기관의 remediation due date가 2026-03-10으로 지정"),
                         "미 연방기관 대응 기한이 2026-03-10으로 지정", "앞의 한국어 수식어와 겹치지 않는다")
        self.assertEqual(ac.korean_terms("CISA KEV에 명시된 U.S. federal remediation due date인 2022-04-15까지"),
                         "CISA KEV에 명시된 미 연방기관 대응 기한인 2022-04-15까지")
        self.assertEqual(ac.korean_terms("대응 기한 2022-06-22"), "대응 기한 2022-06-22")

    def test_finalize_cleans_every_field(self):
        raw = {"root_cause": "r", "exploitation": "KEV에 등재, U.S. federal remediation due date는 2022-06-22",
               "impact": "Remediation Due Date가 지났다", "mitigation": ["Remediation Due Date(2022-06-22)를 지켜 패치"],
               "attack_steps": [step("Initial Access", "T1190", "due date와 상관없이 공격한다 — remediation due date로부터")]}
        a, stats = ac.finalize(raw, {"is_kev": True}, "", T)
        blob = a["exploitation"] + a["scenario"] + a["impact"] + " ".join(a["mitigation"])
        self.assertNotRegex(blob, r"(?i)remediation due date")
        self.assertEqual(a["exploitation"], "KEV에 등재, 미 연방기관 대응 기한은 2022-06-22.")
        self.assertEqual(a["impact"], "미 연방기관 대응 기한이 지났다")
        self.assertEqual(a["mitigation"], ["미 연방기관 대응 기한(2022-06-22)을 지켜 패치", ac.COMPROMISE_CHECK],
                         "악용 근거가 있으니 침해 점검 항목이 붙는다")
        self.assertGreaterEqual(stats["영어 문구 바꿈"], 4)


class FederalWordingTests(unittest.TestCase):
    """미 연방기관 근거는 CISA KEV 뿐 — VulnCheck KEV 를 미 연방기관 목록 · 대응 기한으로 적은 것을 바로잡는다(2026-12-09 운영)."""
    VULNCHECK = {"is_vulncheck_kev": True}

    def test_production_cases_get_the_right_name(self):
        raw = {"root_cause": "r", "exploitation": "미 연방기관 대응 기한에 등재되었으며 악용 근거가 확인되었습니다.",
               "impact": "[추정] 미 연방기관 대응 기한에 등재되어 실제 악용 위험이 존재하며, 하드코딩된 자격 증명 조작으로 시스템이 장악될 수 있다.",
               "mitigation": ["업데이트", "접근 제한"], "attack_steps": [step("Initial Access", "T1190", "노출된 서비스를 공격한다")]}
        a, stats = ac.finalize(raw, self.VULNCHECK, "", T)
        self.assertEqual(a["exploitation"], "VulnCheck KEV에 등재되었으며 악용 근거가 확인되었습니다.")
        self.assertEqual(a["impact"], "[추정] VulnCheck KEV에 등재되어 실제 악용 위험이 존재하며, "
                                      "하드코딩된 자격 증명 조작으로 시스템이 장악될 수 있다.")
        self.assertEqual(stats["미 연방기관 표현 고침(CISA KEV 아님)"], 2)
        self.assertEqual(ac.no_federal("미 연방기관 취약점 카탈로그(VulnCheck KEV)에 등재되어 있어 실제 악용 정황이 확인되었으며, "
                                       "조치가 시급합니다.", self.VULNCHECK),
                         "VulnCheck KEV에 등재되어 있어 실제 악용 정황이 확인되었으며, 조치가 시급합니다.")

    def test_a_made_up_due_date_or_other_federal_claim_is_dropped(self):
        self.assertEqual(ac.no_federal("미 연방기관 대응 기한은 2026-01-01입니다. 서버를 패치한다.", self.VULNCHECK),
                         "서버를 패치한다.", "VulnCheck KEV 에는 기한이 없다 — 날짜를 단 문장은 뺀다")
        ssvc = {"ssvc_exploitation": "active"}
        self.assertEqual(ac.no_federal("미국 연방 정부가 경고했다. 서버를 패치한다.", ssvc), "서버를 패치한다.")
        self.assertEqual(ac.no_federal("미 연방기관 목록에 등재되어 위험하다.", ssvc), "")
        self.assertEqual(ac.no_federal("VulnCheck KEV에 등재되어 있다. 서버를 패치한다.", self.VULNCHECK),
                         "VulnCheck KEV에 등재되어 있다. 서버를 패치한다.", "'연방' 이 없으면 그대로")

    def test_cisa_kev_rows_are_untouched(self):
        text = "미 연방기관 대응 기한은 2026-01-01입니다."
        self.assertEqual(ac.no_federal(text, {"is_kev": True, "is_vulncheck_kev": True}), text)
        raw = {"root_cause": "r", "exploitation": text, "impact": text, "mitigation": [text],
               "attack_steps": [step("Initial Access", "T1190", "노출된 서비스를 공격한다")]}
        a, stats = ac.finalize(raw, {"is_kev": True, "kev_due_date": "2026-01-01"}, "", T)
        self.assertEqual(a["exploitation"], text)
        self.assertEqual((a["impact"], a["mitigation"]), (text, [text, ac.COMPROMISE_CHECK]))
        self.assertEqual(stats["미 연방기관 표현 고침(CISA KEV 아님)"], 0)

    def test_every_field_and_the_fallback(self):
        raw = {"root_cause": "U.S. federal remediation due date는 2026-01-01입니다. 입력값 검증이 없다.",
               "exploitation": "미 연방기관 목록에 등재되어 악용 중이다.",
               "impact": "서비스가 중단된다.", "mitigation": ["미 연방기관 대응 기한(2026-01-01)까지 패치", "접근 제한"],
               "attack_steps": [step("Initial Access", "T1190", "미 연방기관 목록에 오른 취약점이다. 노출된 서비스를 공격한다"),
                                step("Execution", "T1059", "미 연방기관이 경고한 명령을 실행한다")]}
        a, stats = ac.finalize(raw, {"ssvc_exploitation": "active"}, "", T)
        self.assertEqual(a["root_cause"], "입력값 검증이 없다.", "영어 기한 문구도 한국어로 바꾼 뒤 같이 본다")
        self.assertEqual(a["exploitation"], "CISA SSVC 악용 진행 중 판정.", "남은 글이 없으면 근거로 채운다")
        self.assertIn("노출된 서비스를 공격한다 (T1190", a["scenario"])
        self.assertNotIn("연방", a["exploitation"] + a["scenario"] + a["root_cause"] + " ".join(a["mitigation"]))
        self.assertNotIn("T1059", a["scenario"], "글이 다 빠진 단계는 뺀다")
        self.assertEqual(a["mitigation"], ["접근 제한", ac.COMPROMISE_CHECK])
        self.assertEqual(stats["악용 현황 채움"], 1)


class CvssCodeTests(unittest.TestCase):
    """2026-12-09 운영 — 우회책 안내를 벡터 약어별로 적자 대응 방안에 '사용자 상호작용(UI:R)' 이 나왔다(1건은 실제 벡터와 다름).
    예전 분석에도 '네트워크(AV:N)를 통해' 꼴이 702건 있었다. 지워도 문장이 깨지지 않는 꼴만 지운다."""

    def test_codes_in_parentheses_go_with_the_parentheses(self):
        cases = {
            "공격자가 네트워크(AV:N)를 통해 인증(PR:N)이나 사용자 상호작용(UI:N) 없이 접근한다":
                "공격자가 네트워크를 통해 인증이나 사용자 상호작용 없이 접근한다",
            "사용자 상호작용(UI:R) 요구 사항에 따라, 신뢰할 수 없는 링크 접근을 제한하세요.":
                "사용자 상호작용 요구 사항에 따라, 신뢰할 수 없는 링크 접근을 제한하세요.",
            "로컬 공격 벡터(AV:L)와 사용자 상호작용(UI:R)이 필요하므로 로컬 로그인을 제한한다.":
                "로컬 공격 벡터와 사용자 상호작용이 필요하므로 로컬 로그인을 제한한다.",
            "기밀성, 무결성, 가용성에 심각한 영향(C:C/I:C/A:C)을 주며": "기밀성, 무결성, 가용성에 심각한 영향을 주며",
            "완전한 피해(C:C, I:C, A:C)가 발생한다": "완전한 피해가 발생한다",
            "벡터(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)로 보아 원격 공격이다": "벡터로 보아 원격 공격이다",
            "사용자 상호작용(UI:P)을 통해": "사용자 상호작용을 통해",
        }
        for before, after in cases.items():
            self.assertEqual(ac.no_cvss_codes(before), after, before)

    def test_bare_codes_that_can_go_cleanly(self):
        cases = {
            "CVSS C:C/I:C/A:C 지표에 따라 시스템이 장악된다": "CVSS 지표에 따라 시스템이 장악된다",
            "CVSS C/I/A:C 지표에 따라": "CVSS 지표에 따라",
            "CVSS S:C 및 C/I/A:H 지표에 기반할 때": "CVSS 지표에 기반할 때",
            "C:H, I:H, A:H 지표에 따라 영상 데이터가 유출된다": "CVSS 지표에 따라 영상 데이터가 유출된다",
            "CVSS의 UI:R(사용자 상호작용 필요) 항목에 따라": "CVSS의 사용자 상호작용 필요 항목에 따라",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H를 보면": "CVSS를 보면",
            "공격 경로(Network, AV:N)": "공격 경로(Network)",
            "클릭을 유도(UI:R, 예: 링크 클릭 등)한다": "클릭을 유도(예: 링크 클릭 등)한다",
            "영향(C/I/A:H)이 크다": "영향이 크다",
        }
        for before, after in cases.items():
            self.assertEqual(ac.no_cvss_codes(before), after, before)

    def test_mixed_parentheses_keep_only_what_means_something(self):
        """운영 예전 분석의 섞인 괄호 — 약어를 지우고 남은 것이 이음말 · 'CVSS' · '조건' 뿐이면 항목째 뺀다."""
        cases = {
            "인증 없이 중요 데이터에 접근(CWE-862 및 C:H)하여": "인증 없이 중요 데이터에 접근(CWE-862)하여",
            "영향을 미칠 수 있다 (T1485: Data Destruction 또는 C:H/I:H/A:H 기반 영향).":
                "영향을 미칠 수 있다 (T1485: Data Destruction 또는 CVSS 기반 영향).",
            "관리자 계정(PR:L 조건)에 대한 접근 통제 강화": "관리자 계정에 대한 접근 통제 강화",
            "임의 파일(기밀성 높음, CVSS C:H)이 노출된다": "임의 파일(기밀성 높음)이 노출된다",
            "접근함 (T1539: Steal Web Session Cookie 또는 로컬 환경 접근, AV:L).":
                "접근함 (T1539: Steal Web Session Cookie 또는 로컬 환경 접근).",
            "관리 화면(예: AV:N)을 닫는다": "관리 화면을 닫는다",
            "로그(1,000건 이상, AV:N)를 본다": "로그(1,000건 이상)를 본다",
        }
        for before, after in cases.items():
            self.assertEqual(ac.no_cvss_codes(before), after, before)

    def test_links_are_left_alone(self):
        """NVD · FIRST 계산기 주소에는 벡터가 들어 있다(운영 근거 링크 15개) — 링크는 한 글자도 바꾸지 않는다."""
        first = "https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        nvd = "https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator?vector=AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H&version=3.1"
        for text in (f"참고({first})를 보라", f"벡터 계산기 {first} 참고", f"{nvd}."):
            self.assertEqual(ac.no_cvss_codes(text), text)
        self.assertEqual(ac.no_cvss_codes(f"권고문({nvd}, AV:N)"), f"권고문({nvd})")
        self.assertEqual(ac.no_cvss_codes(f"네트워크(AV:N)를 통해 {first} 를 본다"), f"네트워크를 통해 {first} 를 본다")

    def test_other_text_is_left_alone(self):
        for text in ("C:\\Windows\\System32 경로의 DLL", "https://example.com/a:b?x=AV:N", "CVSS 9.8 이므로 즉시 패치",
                     "영향 평가 C:C/I:C/A:C를 바탕으로 한 운영 영향",
                     "원격에서 접근한다 AV:N (T1190: Exploit Public-Facing Application)"):
            self.assertEqual(ac.no_cvss_codes(text), text, "지우면 문장이 깨지는 맨 약어 · 기법 괄호 · 경로 · 링크 · 점수는 그대로 둔다")

    def test_only_the_codes_change(self):
        """초안은 약어가 든 글 전체에서 '빈칸+마침표' 를 붙여 확장자를 망가뜨렸고('조작된 .m3u' → '조작된.m3u', 운영 7곳),
        줄 첫머리의 약어 괄호를 지우며 앞줄과 이었다 — 지운 자리 밖은 한 글자도 바꾸지 않는다."""
        self.assertEqual(ac.no_cvss_codes("공격자는 .pht 또는 .phar 확장자(AV:N)를 올린다. 취약한 .NET Framework"),
                         "공격자는 .pht 또는 .phar 확장자를 올린다. 취약한 .NET Framework")
        self.assertEqual(ac.no_cvss_codes("**초기 접근** – 원격에서 접근한다\n(AV:N) 이어서 실행한다\n**영향** – 영향(C:H)을 준다"),
                         "**초기 접근** – 원격에서 접근한다\n이어서 실행한다\n**영향** – 영향을 준다")
        self.assertEqual(ac.no_cvss_codes("영향 (PR:L 조건). 다음"), "영향. 다음")

    def test_long_leftovers_do_not_hang(self):
        """남은 빈말을 보는 식이 빈칸을 두 갈래로 읽으면 낱말 하나마다 시간이 두 배가 된다(초안에서 22낱말 1.1초)."""
        text = "앞(" + "및 " * 24 + "x AV:N)뒤"
        started = time.monotonic()
        self.assertEqual(ac.no_cvss_codes(text), "앞(" + "및 " * 23 + "x)뒤")
        self.assertLess(time.monotonic() - started, 0.5)

    def test_finalize_cleans_every_field(self):
        raw = {"root_cause": "입력 검증이 없다(CWE-20, AV:N).", "exploitation": "실제 악용 중이다(UI:R).",
               "impact": "심각한 영향(C:H/I:H/A:H)을 준다.",
               "mitigation": ["업데이트", "사용자 상호작용(UI:R)이 필요하므로 문서 열람을 제한한다."],
               "attack_steps": [step("Initial Access", "T1190", "네트워크(AV:N)를 통해 노출된 서비스를 공격한다")]}
        a, stats = ac.finalize(raw, {"is_kev": True}, "", T)
        blob = a["root_cause"] + a["scenario"] + a["impact"] + " ".join(a["mitigation"])
        self.assertNotRegex(blob, r"\b(?:AV|UI|C|I|A):[A-Z]\b")
        self.assertEqual(a["root_cause"], "입력 검증이 없다(CWE-20).")
        self.assertIn("네트워크를 통해 노출된 서비스를 공격한다 (T1190", a["scenario"])
        self.assertEqual(a["mitigation"][1], "사용자 상호작용이 필요하므로 문서 열람을 제한한다.")
        self.assertEqual(stats["CVSS 약어 지움"], 5)

    def test_prompt_says_not_to_write_the_codes(self):
        """2026-12-10 운영 — 7번 규칙에 둔 한국어 예시 '로컬 접근 권한이 있는' 을 새 분석 40건 중 2건이 옮겨 썼다
        (CVE-2017-8570 Office 문서 취약점에 '로컬 접근 권한이 있는 경우 … 로컬 로그인을 제한'). 예시 없이 풀어 쓰라고만 적는다."""
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        self.assertIn("7. Never write CVSS metric codes or vector strings", p)
        self.assertIn("describe the condition in plain Korean words of your own", p)
        self.assertIn("the codes below are only for choosing — do not write them", p)
        self.assertLess(p.index("6. Name each exploitation source"), p.index("7. Never write CVSS"))
        for example in ("원격에서", "로컬 접근 권한이 있는", "사용자가 파일을 열면"):
            self.assertNotIn(example, p)


class PastDueTests(unittest.TestCase):
    """2026-12-10 운영 — KEV 분석 1,473 중 1,469 의 기한이 이미 지났는데 '기한인 2022-05-03까지 조치를 완료하십시오' 처럼
    앞으로 할 일로 적은 곳이 233. 운영 문장 그대로 — 지난 기한만, 오늘과 견줘서 바꾼다."""
    TODAY = "2026-12-10"

    def fix(self, text, due):
        return ac.past_due(text, due, self.TODAY)

    def test_production_forms_become_past(self):
        cases = [
            ("버전으로 업데이트를 적용하며 미 연방기관 대응 기한인 2022-03-24까지 조치를 완료합니다.", "2022-03-24",
             "버전으로 업데이트를 적용하며 미 연방기관 대응 기한(2022-03-24)이 이미 지났으므로 즉시 조치를 완료합니다."),
            ("CISA KEV 대응 기한인 2022-03-24 전까지 제조사 권고문을 참고한다.", "2022-03-24",
             "CISA KEV 대응 기한(2022-03-24)이 이미 지났으므로 즉시 제조사 권고문을 참고한다."),
            ("CISA KEV 미 연방기관 대응 기한인 2026-06-03 이전에 조치를 완료한다.", "2026-06-03",
             "CISA KEV 미 연방기관 대응 기한(2026-06-03)이 이미 지났으므로 즉시 조치를 완료한다."),
            ("CISA KEV 대응 기한인 2022-04-18 이전 및 제조사 권고문에 따라", "2022-04-18",
             "CISA KEV 대응 기한(2022-04-18)이 이미 지났으므로 즉시 제조사 권고문에 따라"),
            ("미 연방기관 대응 기한인 2023-06-02 이전 또는 가급적 빠르게 조치합니다.", "2023-06-02",
             "미 연방기관 대응 기한(2023-06-02)이 이미 지났으므로 즉시 조치합니다."),
            ("미 연방기관 대응 기한인 2022-06-15 이전 또는 가능한 가장 빠른 시일 내에 조치한다.", "2022-06-15",
             "미 연방기관 대응 기한(2022-06-15)이 이미 지났으므로 즉시 조치한다."),
            ("CISA KEV 권고에 따라 2025-09-02까지 조치를 완료해야 합니다.", "2025-09-02",
             "CISA KEV 권고에 따라 미 연방기관 대응 기한(2025-09-02)이 이미 지났으므로 즉시 조치를 완료해야 합니다."),
            ("CISA KEV에 따른 조치 기한(2026-03-10) 전까지 보안 조치를 완료하십시오.", "2026-03-10",
             "CISA KEV에 따른 조치 기한(2026-03-10)이 이미 지났으므로 즉시 보안 조치를 완료하십시오."),
            ("업데이트하거나 2026-03-26까지 미 연방기관 대응 기한 내에 조치", "2026-03-26",
             "업데이트하거나 미 연방기관 대응 기한(2026-03-26)이 이미 지났으므로 즉시 조치"),
            ("조치를 완료한다(미 연방기관 대응 기한인 2022-03-24까지).", "2022-03-24",
             "조치를 완료한다(미 연방기관 대응 기한(2022-03-24)이 이미 지났다)."),
        ]
        for before, due, after in cases:
            self.assertEqual(self.fix(before, due), after, before)

    def test_facts_and_future_dates_are_left_alone(self):
        for text, due in (("CISA KEV에 따른 미 연방기관 대응 기한은 2022-09-07이다.", "2022-09-07"),
                          ("(CISA KEV 대응 기한: 2022-04-15)", "2022-04-15"),
                          ("실제 악용이 확인되었으며 2022-06-15까지 미 연방기관 대응 기한이 지정되었고", "2022-06-15"),
                          ("미국 연방기관의 치료 기한은 2026-03-10까지로 긴급한 대응이 요구된다.", "2026-03-10"),
                          ("미 연방기관 대응 기한인 2026-12-31까지 조치를 완료한다.", "2026-12-31"),
                          ("미 연방기관 대응 기한인 2026-12-10까지 조치를 완료한다.", "2026-12-10"),
                          ("기한인 2022-01-01까지 조치", "")):
            self.assertEqual(self.fix(text, due), text, text)

    def test_obligation_forms_become_past(self):
        """2026-12-10 운영 08:07 — 지난 기한을 '준수' · '에 따라' · '에 맞춰' · '에 유의하여' · '을 참고하여' · '이므로' · '이내에'
        로 적은 곳 45. 운영 문장 그대로."""
        cases = [
            ("미 연방기관 대응 기한(2022-06-22)을 준수해야 합니다.", "2022-06-22",
             "미 연방기관 대응 기한(2022-06-22)이 이미 지났으므로 즉시 조치해야 합니다."),
            ("시스템을 업데이트하고, 미 연방기관 대응 기한(2022-06-22)을 준수하십시오.", "2022-06-22",
             "시스템을 업데이트하고, 미 연방기관 대응 기한(2022-06-22)이 이미 지났으므로 즉시 조치하십시오."),
            ("업데이트를 적용하고, 미 연방기관 대응 기한인 2022-04-15를 준수한다.", "2022-04-15",
             "업데이트를 적용하고, 미 연방기관 대응 기한(2022-04-15)이 이미 지났으므로 즉시 조치한다."),
            ("커널을 업데이트하며 미 연방기관 대응 기한인 2022-10-06을 준수합니다.", "2022-10-06",
             "커널을 업데이트하며 미 연방기관 대응 기한(2022-10-06)이 이미 지났으므로 즉시 조치합니다."),
            ("미 연방기관 대응 기한인 2022-03-24를 준수하여, Adobe Flash Player를 업데이트한다.", "2022-03-24",
             "미 연방기관 대응 기한(2022-03-24)이 이미 지났으므로 즉시 Adobe Flash Player를 업데이트한다."),
            ("기한(2022-06-22)을 준수하여야 합니다.", "2022-06-22", "기한(2022-06-22)이 이미 지났으므로 즉시 조치하여야 합니다."),
            ("CISA KEV에 명시된 미 연방기관 대응 기한(2022-05-03) 준수를 권장합니다.", "2022-05-03",
             "CISA KEV에 명시된 미 연방기관 대응 기한(2022-05-03)이 이미 지났으므로 즉시 조치를 권장합니다."),
            ("업데이트를 적용합니다 (미 연방기관 대응 기한 2022-04-15 준수).", "2022-04-15",
             "업데이트를 적용합니다 (미 연방기관 대응 기한(2022-04-15)이 이미 지났다)."),
            ("업데이트를 적용하고, CISA KEV 대응 기한(2022-06-10) 준수", "2022-06-10",
             "업데이트를 적용하고, CISA KEV 대응 기한(2022-06-10)이 이미 지났다"),
            ("CISA KEV 연방 기관 구제 기한인 2022-03-24에 따라 긴급히 대응 조치를 완료하십시오.", "2022-03-24",
             "CISA KEV 연방 기관 구제 기한(2022-03-24)이 이미 지났으므로 긴급히 대응 조치를 완료하십시오."),
            ("미 연방기관 대응 기한인 2022-04-27에 맞춰 Microsoft 보안 권고문을 참고하여 시스템을 업데이트합니다.", "2022-04-27",
             "미 연방기관 대응 기한(2022-04-27)이 이미 지났으므로 즉시 Microsoft 보안 권고문을 참고하여 시스템을 업데이트합니다."),
            ("CISA KEV에서 지정한 미 연방기관 대응 기한(2022-04-18)을 참고하여 신속히 조치한다.", "2022-04-18",
             "CISA KEV에서 지정한 미 연방기관 대응 기한(2022-04-18)이 이미 지났으므로 신속히 조치한다."),
            ("미 연방기관 대응 기한은 2022-04-18이므로 긴급한 조치가 필요합니다.", "2022-04-18",
             "미 연방기관 대응 기한(2022-04-18)이 이미 지났으므로 긴급한 조치가 필요합니다."),
            ("CISA KEV 지정 미 연방기관 대응 기한인 2022-06-15 이내에 조치를 완료해야 합니다.", "2022-06-15",
             "CISA KEV 지정 미 연방기관 대응 기한(2022-06-15)이 이미 지났으므로 즉시 조치를 완료해야 합니다."),
            # 한 문장에 '므로' 가 이미 있으면 '지났고' 로 잇는다
            ("실제 악용이 확인되었으므로, 미 연방기관 대응 기한인 2022-03-24에 유의하여 즉각적인 조치가 필요합니다.", "2022-03-24",
             "실제 악용이 확인되었으므로, 미 연방기관 대응 기한(2022-03-24)이 이미 지났고 즉각적인 조치가 필요합니다."),
            ("수정 버전이 제공되지 않으므로, 2022-04-21의 미 연방기관 대응 기한을 참고하여 권고에 따른 조치를 검토합니다.", "2022-04-21",
             "수정 버전이 제공되지 않으므로, 미 연방기관 대응 기한(2022-04-21)이 이미 지났고 즉시 권고에 따른 조치를 검토합니다."),
            ("취약점이 확인되었다. 미 연방기관 대응 기한(2022-06-22)을 준수해야 합니다.", "2022-06-22",
             "취약점이 확인되었다. 미 연방기관 대응 기한(2022-06-22)이 이미 지났으므로 즉시 조치해야 합니다."),
        ]
        for before, due, after in cases:
            self.assertEqual(self.fix(before, due), after, before)
            self.assertEqual(self.fix(after, due), after, after)

    def test_since_before_is_not_a_deadline(self):
        """'기한(…) 이전부터 권고된 조치' 의 '이전' 은 기한이 아니다 — 앞 판은 '…지났으므로 즉시 부터' 로 깨뜨렸고, 저장된 그 글은 되돌린다."""
        for text in ("미 연방기관 대응 기한(2022-04-21) 이전부터 권고된 조치를 이행한다",
                     "미 연방기관 대응 기한(2022-04-21) 전부터 권고된 조치를 이행한다"):
            self.assertEqual(self.fix(text, "2022-04-21"), text)
        self.assertEqual(self.fix("미 연방기관 대응 기한(2022-04-21)이 이미 지났으므로 즉시 부터 권고된 조치를 이행한다", "2022-04-21"),
                         "미 연방기관 대응 기한(2022-04-21)이 이미 지났으므로 즉시 권고된 조치를 이행한다")

    def test_now_is_dropped_before_an_urgent_word(self):
        self.assertEqual(self.fix("업데이트를 적용하고, 미 연방기관 대응 기한(2022-06-22)이 이미 지났으므로 즉시 긴급 조치를 완료해야 합니다.",
                                  "2022-06-22"),
                         "업데이트를 적용하고, 미 연방기관 대응 기한(2022-06-22)이 이미 지났으므로 긴급 조치를 완료해야 합니다.")

    def test_obligation_facts_are_left_alone(self):
        for text, due in (("제조사 권고문(https://helpx.adobe.com/a.html) 및 CISA KEV 대응 기한(2022-03-24)을 참고하여 제품을 업데이트한다.",
                           "2022-03-24"),
                          ("미 연방기관 대응 기한은 2022-09-07로 긴급한 대응이 요구된다.", "2022-09-07"),
                          ("미 연방기관 대응 기한이 2022-10-06인 긴급한 취약점입니다.", "2022-10-06"),
                          ("CISA SSVC 악용 판정 및 2022-03-24의 미 연방기관 대응 기한이 지정되어 있으며", "2022-03-24"),
                          ("미 연방기관 대응 기한(2022-07-28)이 설정된 CISA KEV 권고에 따라 보안 업데이트를 적용합니다.", "2022-07-28"),
                          ("(CISA KEV 미 연방기관 대응 기한: 2022-06-22, 참고: https://crbug.com/722756)", "2022-06-22"),
                          ("미 연방기관 대응 기한인 2026-12-31을 준수합니다.", "2026-12-31")):
            self.assertEqual(self.fix(text, due), text, text)

    def test_english_due_phrase_is_translated_first(self):
        stats = Counter()
        text = "CISA KEV에 명시된 U.S. federal remediation due date인 2022-04-15까지 제조사 권고문의 수정 버전으로 업데이트를 적용하세요."
        self.assertEqual(ac.tidy_text(text, {"is_kev": True, "kev_due_date": "2022-04-15"}, self.TODAY, stats),
                         "CISA KEV에 명시된 미 연방기관 대응 기한(2022-04-15)이 이미 지났으므로 즉시 제조사 권고문의 수정 버전으로 "
                         "업데이트를 적용하세요.")
        self.assertEqual((stats["영어 문구 바꿈"], stats["지난 KEV 기한 고침"]), (1, 1))


class SsvcEnglishTests(unittest.TestCase):
    """2026-12-10 운영 — 근거 줄의 SSVC 영어 값을 옮긴 꼴: '…진행 중(active)' 79 · 'Exploitation: active' 88 ·
    'Exploitation=active' 8 · '판정 … active 상태' 41곳. 근거 줄은 한국어로 바꾸고, 저장된 글은 이 꼴만 한국어로."""

    def test_production_forms(self):
        cases = {
            "VulnCheck KEV 등재 및 CISA SSVC Exploitation: active 판정으로 악용이 진행 중입니다.":
                "VulnCheck KEV 등재 및 CISA SSVC 악용 진행 중 판정으로 악용이 진행 중입니다.",
            "CISA SSVC 판정 Exploitation=active로 악용 진행 중이며": "CISA SSVC 판정 악용 진행 중으로 악용 진행 중이며",
            "CISA SSVC 판정은 Exploitation=active, Automatable=no, Technical Impact=total 이다":
                "CISA SSVC 판정은 악용 진행 중, 자동화 어려움, 기술적 영향 전면 이다",
            "CISA SSVC 판정에서 active 상태로 평가된 바와 같이": "CISA SSVC 판정에서 악용 진행 중 상태로 평가된 바와 같이",
            "CISA SSVC Exploitation 판정 active 상태로 실제 악용이 확인": "CISA SSVC 판정 악용 진행 중 상태로 실제 악용이 확인",
            "CISA SSVC 판정 결과 악용이 진행 중(active)입니다.": "CISA SSVC 판정 결과 악용이 진행 중입니다.",
            "CISA SSVC 악용 상태는 active(악용 진행 중)로 긴급 대응이 요구됩니다.": "CISA SSVC 악용 상태는 악용 진행 중으로 긴급 대응이 요구됩니다.",
            "VulnCheck KEV 및 CISA SSVC(active)에서도 악용 중으로 판정되었습니다.": "VulnCheck KEV 및 CISA SSVC에서도 악용 중으로 판정되었습니다.",
            "KEV, VulnCheck KEV, CISA SSVC Exploitation(active)에 등재되어": "KEV, VulnCheck KEV, CISA SSVC에 등재되어",
            "CISA SSVC 판정 결과 Exploitation이 active 상태이다.": "CISA SSVC 판정 결과 악용 진행 중 상태이다.",
            "기밀성, 무결성, 가용성에 심각한 영향(total)을 줄 수 있다": "기밀성, 무결성, 가용성에 심각한 영향을 줄 수 있다",
        }
        for before, after in cases.items():
            self.assertEqual(ac.no_ssvc_english(before), after, before)

    def test_other_english_is_left_alone(self):
        for text in ("(T1203: Exploitation for Client Execution)", "Exploitation for Privilege Escalation 기법",
                     "Active Directory 계정을 점검한다", "allowAllAccess(true)로 설정", "CVSS 9.8 (Total) 기준", "개념증명(PoC) 실행"):
            self.assertEqual(ac.no_ssvc_english(text), text)

    def test_facts_give_ssvc_values_in_korean(self):
        facts = analyzer.facts_of({"id": "C", "ssvc_exploitation": "active", "ssvc_automatable": "no",
                                   "ssvc_technical_impact": "partial"})
        self.assertIn("- CISA SSVC 판정: 악용 진행 중\n", facts)
        self.assertIn("CISA SSVC 판정: 악용 진행 중 · 자동화 어려움 · 기술적 영향 부분", facts)
        self.assertNotRegex(facts, r"Exploitation[:=]|Automatable|Technical Impact|\bactive\b")
        self.assertIn("CISA SSVC 판정: 악용 확인 안 됨 · Automatable maybe",
                      analyzer.facts_of({"id": "C", "ssvc_exploitation": "none", "ssvc_automatable": "maybe"}),
                      "모르는 값은 이름과 함께 그대로")
        self.assertEqual(ac.exploitation_fallback({"ssvc_exploitation": "active"}), "CISA SSVC 악용 진행 중 판정")


class CompromiseCheckTests(unittest.TestCase):
    """2026-12-10 운영 — VulnCheck KEV 새 알림 9건 중 2건이 대응 방안 3개를 업데이트 · 우회책으로 채우고 침해 점검을 뺐다.
    판별식은 반영 뒤 새 분석 89건에서 그 2건만 '없음' 으로 잡았다."""

    def test_detects_production_phrasings(self):
        for item in ("시스템 로그, 예기치 않은 계정, 파일 또는 프로세스를 점검하여 침해 흔적이 있는지 확인한다.",
                     "취약점 악용 징후가 있는지 노출된 시스템의 로그 및 시스템 상태를 점검한다.",
                     "로그 및 시스템을 점검하여 손상 징후가 있는지 확인한다.",
                     "로그, 비정상적인 프로세스, 파일 생성 등 시스템 내 침해 지표(IoC)가 있는지 확인합니다.", ac.COMPROMISE_CHECK):
            self.assertTrue(ac.is_compromise_check(item), item)
        for item in ("Widget 2.4.1 이상으로 업데이트", "관리 인터페이스에 대한 네트워크 접근을 신뢰할 수 있는 소스로만 제한한다.",
                     "Snort sid 41698 탐지 규칙을 배포하여 공격 시도를 탐지한다.", "파일 업로드 기능의 파일 형식 허용 목록 설정을 검토한다."):
            self.assertFalse(ac.is_compromise_check(item), item)

    def test_finalize_adds_it_only_when_evidence_and_missing(self):
        raw = {"root_cause": "r", "exploitation": "실제 악용 중", "impact": "i",
               "attack_steps": [step("Initial Access", "T1190", "공격한다")],
               "mitigation": ["Widget 2.4.1 이상으로 업데이트", "관리 인터페이스 접근을 신뢰된 소스로 제한", "업로드 형식 허용 목록 설정"]}
        a, stats = ac.finalize(raw, {"is_vulncheck_kev": True}, "Fixed versions: 2.4.1", T)
        self.assertEqual(a["mitigation"][-1], ac.COMPROMISE_CHECK)
        self.assertEqual(stats["침해 점검 항목 채움"], 1)
        a, _ = ac.finalize(raw, {}, "Fixed versions: 2.4.1", T)
        self.assertNotIn(ac.COMPROMISE_CHECK, a["mitigation"], "악용 근거가 없으면 붙이지 않는다")
        has = {**raw, "mitigation": raw["mitigation"] + ["로그를 점검해 침해 흔적을 확인한다"]}
        a, _ = ac.finalize(has, {"is_kev": True}, "Fixed versions: 2.4.1", T)
        self.assertNotIn(ac.COMPROMISE_CHECK, a["mitigation"], "이미 있으면 붙이지 않는다")
        full = {**raw, "mitigation": raw["mitigation"] + ["항목 넷", "항목 다섯"]}
        a, _ = ac.finalize(full, {"is_kev": True}, "Fixed versions: 2.4.1", T)
        self.assertEqual(len(a["mitigation"]), ac.MAX_MITIGATION, "다섯 개가 다 찼으면 붙이지 않는다")

    def test_prompt_makes_the_item_required(self):
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        self.assertIn("This item is required whenever there is exploitation evidence — do not drop it to make room for "
                      "more workarounds", p)
        self.assertIn("If CISA KEV gives a due date, put it in this item as a fact — the deadline U.S. federal agencies were "
                      "given — not as a deadline for the reader; most due dates have already passed", p)
        self.assertIn("The CISA SSVC line is CISA's assessment that exploitation is ongoing", p)
        self.assertNotIn("Exploitation: active", p)


class StoredTidyTests(unittest.TestCase):
    """저장된 분석(export 네 칸)에 지금 정리 규칙을 건다 — 2026-12-10 운영 분석 11,059 중 958건이 바뀌고, 바뀐 2,292곳이 모두
    대상 꼴 곁이었다(줄 수 · 링크 그대로, 두 번 걸면 그대로)."""
    TODAY = "2026-12-10"
    STATE = {"is_kev": True, "kev_due_date": "2022-03-24", "ssvc_exploitation": "active"}

    def test_every_field_and_scenario_lines(self):
        analysis = {
            "root_cause": "네트워크(AV:N)를 통해 공격한다.",
            "scenario": "MITRE ATT&CK 기반 공격 흐름:\n"
                        "**실제 악용** – CISA SSVC Exploitation: active 판정, 미 연방기관 대응 기한인 2022-03-24까지 조치가 요구된다.\n"
                        "**초기 접근(Initial Access)** – 공격자는 네트워크(AV:N)를 통해 요청을 보낸다. (T1190: Exploit Public-Facing "
                        "Application). [추정]\n"
                        "**실행(Execution)** – 명령을 실행한다 (T1059: Command and Scripting Interpreter).",
            "impact": "심각한 영향(total)을 준다.",
            "mitigation": ["미 연방기관 대응 기한인 2022-03-24까지 업데이트한다.", "https://first.org/cvss/calculator/3.1#CVSS:3.1/AV:N"],
        }
        out, stats = ac.tidy_stored(analysis, self.STATE, self.TODAY)
        self.assertEqual(out["root_cause"], "네트워크를 통해 공격한다.")
        self.assertEqual(out["exploitation"],
                         "CISA SSVC 악용 진행 중 판정, 미 연방기관 대응 기한(2022-03-24)이 이미 지났으므로 즉시 조치가 요구된다.",
                         "13차 앞 분석의 시나리오 악용 줄은 악용 현황 칸으로 옮긴다")
        self.assertEqual(out["scenario"].split("\n"), [
            "MITRE ATT&CK 기반 공격 흐름:",
            "**초기 접근(Initial Access)** – 공격자는 네트워크를 통해 요청을 보낸다. (T1190: Exploit Public-Facing Application). [추정]",
            "**실행(Execution)** – 명령을 실행한다 (T1059: Command and Scripting Interpreter)."])
        self.assertEqual(out["impact"], "심각한 영향을 준다.")
        self.assertEqual(out["mitigation"], ["미 연방기관 대응 기한(2022-03-24)이 이미 지났으므로 즉시 업데이트한다.",
                                             "https://first.org/cvss/calculator/3.1#CVSS:3.1/AV:N"], "링크는 그대로")
        self.assertEqual(dict(stats), {"악용 줄 칸으로 옮김": 1, "CVSS 약어 지움": 2, "SSVC 영어 값 바꿈": 2, "지난 KEV 기한 고침": 2})
        self.assertNotIn("exploitation", analysis, "받은 dict 는 바꾸지 않는다")
        again, more = ac.tidy_stored(out, self.STATE, self.TODAY)
        self.assertEqual((again, dict(more)), (out, {}), "두 번 걸어도 같다")

    def test_federal_wording_on_a_non_kev_row_and_the_fallback(self):
        state = {"is_vulncheck_kev": True}
        analysis = {"scenario": "MITRE ATT&CK 기반 공격 흐름:\n**실제 악용** – 미 연방기관 대응 기한 2026-01-01까지 조치.\n"
                                "**실행(Execution)** – 미 연방기관이 경고한 명령을 실행한다 (T1059: Command and Scripting Interpreter).\n"
                                "**초기 접근(Initial Access)** – 서비스를 공격한다.",
                    "mitigation": ["미 연방기관 대응 기한(2026-01-01)까지 패치", "접근 제한"]}
        out, stats = ac.tidy_stored(analysis, state, self.TODAY)
        self.assertEqual(out["scenario"].split("\n"), ["MITRE ATT&CK 기반 공격 흐름:",
                                                       "**초기 접근(Initial Access)** – 서비스를 공격한다."],
                         "글이 다 빠진 단계 줄은 뺀다")
        self.assertEqual(out["exploitation"], "VulnCheck KEV 등재.", "글이 다 빠진 악용 현황은 근거로 채운다")
        self.assertEqual(out["mitigation"], ["접근 제한"])
        self.assertEqual(stats["미 연방기관 표현 고침(CISA KEV 아님)"], 3)
        self.assertEqual(stats["악용 줄 칸으로 옮김"], 1)

    def test_exploitation_field_of_a_new_analysis(self):
        """판 9 분석 — 악용 현황 칸을 그대로 정리하고, 시나리오에서 옮길 줄은 없다. 근거가 없으면 빈 칸은 뺀다."""
        analysis = {"exploitation": "미 연방기관 목록에 올랐다.", "scenario": "MITRE ATT&CK 기반 공격 흐름:\n**실행(Execution)** – 실행한다."}
        out, stats = ac.tidy_stored(analysis, {}, self.TODAY)
        self.assertNotIn("exploitation", out, "근거가 없으면 채우지 않고 칸을 뺀다")
        self.assertEqual(out["scenario"], analysis["scenario"])
        self.assertEqual(dict(stats), {"미 연방기관 표현 고침(CISA KEV 아님)": 1})
        kept = {"exploitation": "CISA KEV 등재.", "scenario": "MITRE ATT&CK 기반 공격 흐름:\n**실제 악용** – 다른 글."}
        out, stats = ac.tidy_stored(kept, {"is_kev": True}, self.TODAY)
        self.assertIs(out, kept, "칸이 이미 있으면 시나리오에서 옮기지 않는다")

    def test_new_list_fields_are_tidied_like_mitigation(self):
        analysis = {"exposure": ["네트워크(AV:N)로 노출된 관리 화면이 있는지 확인한다.", "미 연방기관 목록 확인"],
                    "detection": ["사용자 상호작용(UI:R) 뒤 실행되는 프로세스를 본다.", 7]}
        out, stats = ac.tidy_stored(analysis, {"is_vulncheck_kev": True}, self.TODAY)
        self.assertEqual(out["exposure"], ["네트워크로 노출된 관리 화면이 있는지 확인한다.", "VulnCheck KEV 확인"])
        self.assertEqual(out["detection"], ["사용자 상호작용 뒤 실행되는 프로세스를 본다.", 7], "글이 아닌 항목은 손대지 않는다")
        self.assertEqual(dict(stats), {"CVSS 약어 지움": 2, "미 연방기관 표현 고침(CISA KEV 아님)": 1})

    def test_untouched_analysis_is_returned_as_is(self):
        analysis = {"root_cause": "입력 검증이 없다.", "mitigation": ["업데이트"]}
        out, stats = ac.tidy_stored(analysis, self.STATE, self.TODAY)
        self.assertIs(out, analysis)
        self.assertEqual(stats, Counter())

    def test_export_tidies_every_row_it_writes(self):
        import export_dashboard_data as ex
        rows = [{"id": "CVE-1", **self.STATE, "analysis": {"mitigation": ["네트워크(AV:N) 접근을 제한한다"]}},
                {"id": "CVE-2", "analysis": {"root_cause": "입력 검증이 없다."}}, {"id": "CVE-3"}]
        counts = ex.tidy_analyses(rows, self.TODAY)
        self.assertEqual(rows[0]["analysis"]["mitigation"], ["네트워크 접근을 제한한다"])
        self.assertEqual(counts, {"분석": 1, "CVSS 약어 지움": 1})
        self.assertEqual(ex.tidy_analyses(rows, self.TODAY), {}, "두 번째는 바꿀 것이 없다")

    def test_export_carries_the_second_stage_fields(self):
        """13차 — 악용 현황 · 노출 확인 · 탐지 방법 칸과 규칙 판(화면이 판 9 부터 '지금 할 일' 로 부른다)을 싣는다."""
        import export_dashboard_data as ex
        state = {"analysis": {"rule": 9, "root_cause": " 원인 ", "scenario": "S", "impact": "I", "exploitation": "CISA KEV 등재.",
                              "mitigation": ["a", " ", 3, "b"], "exposure": ["e1", "e2", "e3", "e4"], "detection": "글 하나",
                              "basis": ["kev"], "stale": True}}
        self.assertEqual(ex._analysis_of(state, "T0"), {
            "root_cause": "원인", "scenario": "S", "impact": "I", "exploitation": "CISA KEV 등재.",
            "mitigation": ["a", "b"], "exposure": ["e1", "e2", "e3"], "rule": 9}, "근거 · stale 같은 관리 값은 싣지 않는다")
        self.assertEqual(ex._analysis_of(state, "T2"), {}, "알림 등급이 아니면 싣지 않는다")
        self.assertNotIn("rule", ex._analysis_of({"analysis": {"root_cause": "r"}}, "T1"), "판이 없는 예전 분석")
        self.assertNotIn("rule", ex._analysis_of({"analysis": {"rule": True, "root_cause": "r"}}, "T1"))
        self.assertEqual(ex._analysis_of({"analysis": {"rule": 9, "mitigation": "글 하나"}}, "T1"), {}, "글이 없으면 판만 싣지 않는다")

    def test_export_keeps_going_when_one_row_fails(self):
        import export_dashboard_data as ex
        rows = [{"id": "CVE-1", "analysis": {"root_cause": "x"}},
                {"id": "CVE-2", **self.STATE, "analysis": {"mitigation": ["네트워크(AV:N) 접근을 제한한다"]}}]
        real = ac.tidy_stored

        def flaky(analysis, state, today):
            if state["id"] == "CVE-1":
                raise ValueError("깨진 행")
            return real(analysis, state, today)

        with mock.patch.object(ex.analysis_check, "tidy_stored", side_effect=flaky):
            counts = ex.tidy_analyses(rows, self.TODAY)
        self.assertEqual(counts, {"정리 실패(글 그대로)": 1, "분석": 1, "CVSS 약어 지움": 1})
        self.assertEqual((rows[0]["analysis"], rows[1]["analysis"]["mitigation"]),
                         ({"root_cause": "x"}, ["네트워크 접근을 제한한다"]))


class MitigationTests(unittest.TestCase):
    FACTS = ("Affected products:\n- Acme Widget: 2.0 부터 2.4.1 이전\nFixed versions: - widget: Debian:12 2.4.1-1+deb12u1\n"
             "References:\n- https://acme.example/advisory/3.9.9/fix\nCVSS: 9.8")

    def test_versions_not_in_the_input_are_dropped(self):
        stats = Counter()
        items = ["Acme Widget 2.4.1 이상으로 업데이트", "Acme Widget 2.5.0 이상으로 업데이트",
                 "권고문 https://acme.example/advisory/3.9.9/fix 참고", "CVSS 9.8 이므로 즉시 패치",
                 "v2.4 이상으로 올린다", "2.4 버전 이상으로 올린다", "공격 성공률 94.3% 감소", "관리 인터페이스 접근 제한",
                 "관리 인터페이스 접근 제한"]
        out = ac.check_mitigation(items, self.FACTS, stats)
        self.assertEqual(out, ["Acme Widget 2.4.1 이상으로 업데이트", "권고문 https://acme.example/advisory/3.9.9/fix 참고",
                               "CVSS 9.8 이므로 즉시 패치", "공격 성공률 94.3% 감소", "관리 인터페이스 접근 제한"])
        self.assertEqual(stats["대응 방안 지움(없는 버전)"], 3, "2.5.0 · v2.4 · '2.4 버전' — 2.4 는 2.4.1 의 앞부분일 뿐")

    def test_version_series_and_ranges(self):
        stats = Counter()
        facts = "Squid 3.x before 3.3.12 · DAEMON Tools Lite: 12.5.0.2421 부터 12.6.0.* 이전 · BlackMoon 1.0 through 1.5"
        out = ac.check_mitigation(["Squid 3.3.x 버전은 3.3.12 이상으로", "12.6.0.* 이상으로 업데이트", "2.6.0.* 이상으로 업데이트",
                                   "BlackMoon 1.0~1.5 버전 사용 중단", "BlackMoon 1.0~1.6 버전 사용 중단", "1.0.0~rc1 로 올린다"], facts, stats)
        self.assertEqual(out, ["Squid 3.3.x 버전은 3.3.12 이상으로", "12.6.0.* 이상으로 업데이트", "BlackMoon 1.0~1.5 버전 사용 중단"])
        self.assertEqual(stats["대응 방안 지움(없는 버전)"], 3, "2.6.0.* 는 12.6.0.* 가 아니다 · 1.6 은 없다 · 1.0.0~rc1 도 없다")

    def test_distribution_suffix_counts_as_the_same_version_and_cap(self):
        stats = Counter()
        self.assertEqual(ac.check_mitigation(["2.4.1-1+deb12u1 로 올린다", "2.4.1-1 로 올린다"], self.FACTS, stats),
                         ["2.4.1-1+deb12u1 로 올린다", "2.4.1-1 로 올린다"])
        many = [f"조치 {i}" for i in range(8)]
        self.assertEqual(len(ac.check_mitigation(many, "", stats)), ac.MAX_MITIGATION)

    def test_long_items_are_kept_whole_and_too_long_ones_cut_at_a_word(self):
        """2026-12-09 운영 — 예전 300자 상한이 링크 · 버전 목록 · KEV 기한 가운데서 잘랐다(CVE-2014-0160 '…대응 기한인 2022')."""
        stats = Counter()
        heartbleed = ("제조사 권고문의 수정 버전 또는 제조사 권고문(https://support.f5.com/kb/en-us/solutions/public/15000/100/"
                      "sol15159.html?sr=36517217, http://www.getchef.com/blog/2014/04/09/chef-server-heartbleed-cve-2014-0160-releases/, "
                      "http://www.debian.org/security/2014/dsa-2896)에 따라 안전한 버전으로 업데이트를 적용해야 하며, "
                      "CISA KEV 미 연방기관 대응 기한인 2022-05-25까지 조치를 완료해야 한다.")
        self.assertGreater(len(heartbleed), 300)
        self.assertEqual(ac.check_mitigation([heartbleed], "", stats), [heartbleed], "600자 안이면 그대로")
        self.assertEqual(stats["대응 방안 줄임"], 0)

        long_item = "취약한 관리 인터페이스 접근을 제한한다 " * 30 + "https://example.com/a/very/long/path"
        out = ac.check_mitigation([long_item], "", stats)[0]
        self.assertLessEqual(len(out), ac.MAX_MITIGATION_TEXT)
        self.assertTrue(out.endswith("…"))
        self.assertTrue(long_item.startswith(out[:-1]), "앞부분은 그대로")
        self.assertEqual(long_item[len(out) - 1], " ", "낱말 가운데서 끊지 않는다")
        self.assertEqual(stats["대응 방안 줄임"], 1)

        url = "https://vendor.example/advisories/" + "x" * 80
        self.assertEqual(ac.shorten("가" * 540 + " " + url, ac.MAX_MITIGATION_TEXT), "가" * 540 + "…",
                         "경계에 걸친 링크를 반쪽만 남기지 않는다")
        self.assertEqual(ac.shorten("x" * 700, 600), "x" * 599 + "…", "빈칸이 없으면 글자로 자른다")
        self.assertEqual(ac.shorten("짧은 글", 600), "짧은 글")

    def test_versions_are_checked_on_the_whole_item(self):
        stats = Counter()
        item = "관리 인터페이스 접근을 제한한다. " * 20 + "Acme Widget 9.9.9 이상으로 업데이트"
        self.assertGreater(item.index("9.9.9"), 300)
        self.assertEqual(ac.check_mitigation([item], self.FACTS, stats), [])
        self.assertEqual(stats["대응 방안 지움(없는 버전)"], 1, "예전에는 300자에서 잘려 이 버전을 보지 못했다")

    def test_compact_keeps_items_up_to_the_same_cap(self):
        item = "가" * 450
        self.assertEqual(report.compact({"mitigation": [item]})["mitigation"], [item])
        self.assertEqual(len(report.compact({"mitigation": ["가" * 900]})["mitigation"][0]), ac.MAX_MITIGATION_TEXT)


class FinalizeTests(unittest.TestCase):
    RAW = {"root_cause": "원인", "exploitation": "실제 공격에 쓰이고 있다 [추정]", "impact": "영향",
           "attack_steps": [step("Initial Access", "T1190", "요청")], "mitigation": ["패치"]}

    def test_exploitation_field_only_with_evidence(self):
        """13차 — 악용 현황은 시나리오 첫 줄이 아니라 따로 칸이다. 글 끝은 예전 줄처럼 마침표 하나."""
        a, stats = ac.finalize(self.RAW, {"is_kev": True}, "", T)
        self.assertEqual(a["exploitation"], "실제 공격에 쓰이고 있다.")
        self.assertNotIn("실제 악용", a["scenario"])
        self.assertEqual(a["scenario"].split("\n")[1], "**초기 접근(Initial Access)** – 요청 (T1190: Exploit Public-Facing Application).")
        a, stats = ac.finalize(self.RAW, {"has_metasploit_module": True}, "", T)
        self.assertNotIn("exploitation", a, "무기화는 악용 확인이 아니다")
        self.assertEqual(stats["악용 현황 뺌(근거 없음)"], 1)
        a, _ = ac.finalize({**self.RAW, "exploitation": "KEV 등재. 악용 중이다..."}, {"is_kev": True}, "", T)
        self.assertEqual(a["exploitation"], "KEV 등재. 악용 중이다.")

    def test_missing_exploitation_sentence_is_filled_from_evidence(self):
        raw = {**self.RAW, "exploitation": ""}
        a, stats = ac.finalize(raw, {"is_kev": True, "kev_due_date": "2026-12-20", "is_kev_ransomware": True,
                                     "is_vulncheck_kev": True, "ssvc_exploitation": "active"}, "", T)
        self.assertEqual(a["exploitation"],
                         "CISA KEV 등재(미 연방기관 대응 기한 2026-12-20) · 랜섬웨어 캠페인 사용 확인 · "
                         "VulnCheck KEV 등재 · CISA SSVC 악용 진행 중 판정.")
        self.assertEqual(stats["악용 현황 채움"], 1)

    def test_no_usable_step_means_no_analysis(self):
        a, stats = ac.finalize({**self.RAW, "attack_steps": [{"tactic": "", "description": ""}]}, {}, "", T)
        self.assertIsNone(a)
        self.assertEqual(stats["단계 없음"], 1)


class SecondStageFieldsTests(unittest.TestCase):
    """13차(AI 분석 2단계) — 지금 할 일(대응 방안) · 노출 확인 · 탐지 방법 칸의 검증."""
    RULES = ("Affected products:\n- Acme Widget: 2.0 부터 2.4.1 이전\nFixed versions (OSV / Linux distributions): none\n\n"
             "[Public detection rules found]\n- Sigma: Acme Widget RCE Attempt\n"
             "- Suricata · Snort (ET Open) sid 2059001: ET EXPLOIT Acme RCE\n")
    BASE = {"root_cause": "원인", "impact": "영향", "attack_steps": [step("Initial Access", "T1190", "요청")]}

    def final(self, facts="", state=None, **fields):
        return ac.finalize({**self.BASE, **fields}, state or {}, facts, T)

    def test_exposure_and_detection_are_checked_and_capped(self):
        a, stats = self.final(self.RULES, mitigation=["업데이트"],
                              exposure=["Acme Widget 2.0 부터 2.4.1 이전 버전을 쓰는지 확인한다", "Acme Widget 2.5.0 을 쓰는지 확인한다",
                                        "관리 화면이 인터넷에 열려 있는지 확인한다", "업로드 기능을 켰는지 확인한다", "넷째 항목"],
                              detection="웹 서버 로그에서 /api/upload 요청을 찾는다 [추정]")
        self.assertEqual(a["exposure"], ["Acme Widget 2.0 부터 2.4.1 이전 버전을 쓰는지 확인한다",
                                         "관리 화면이 인터넷에 열려 있는지 확인한다", "업로드 기능을 켰는지 확인한다"])
        self.assertEqual((stats["노출 확인 지움(없는 버전)"], stats["노출 확인 넘침"]), (1, 1))
        self.assertEqual(a["detection"], [ac.DETECTION_RULES, "웹 서버 로그에서 /api/upload 요청을 찾는다 [추정]"],
                         "글 하나로 낸 칸도 항목으로 읽고, 찾은 룰이 있으면 룰 항목을 맨 앞에 둔다")
        self.assertEqual(stats["탐지 룰 항목 채움"], 1)
        a, _ = self.final("", mitigation=["업데이트"], exposure=[], detection=[" "])
        self.assertFalse({"exposure", "detection", "exploitation"} & set(a), "빈 칸은 두지 않는다")

    def test_rule_items_move_from_mitigation_and_unknown_sids_are_dropped(self):
        a, stats = self.final(self.RULES,
                              mitigation=["Acme Widget 2.4.1 이상으로 업데이트", "관리 화면 접근을 신뢰된 주소로 제한",
                                          "Suricata sid 2059001 룰을 IPS 에 배포해 공격을 탐지한다"],
                              detection=["Snort sid 2059999 시그니처로 탐지한다", "웹 서버 로그에서 /api/upload 요청을 찾는다"])
        self.assertEqual(a["mitigation"], ["Acme Widget 2.4.1 이상으로 업데이트", "관리 화면 접근을 신뢰된 주소로 제한"])
        self.assertEqual(a["detection"], ["웹 서버 로그에서 /api/upload 요청을 찾는다",
                                          "Suricata sid 2059001 룰을 IPS 에 배포해 공격을 탐지한다"])
        self.assertEqual((stats["탐지 룰 항목 옮김"], stats["탐지 방법 지움(없는 SID)"], stats["탐지 룰 항목 채움"]), (1, 1, 0),
                         "지어낸 SID 는 장비에 없는 룰을 찾게 한다 · 룰 항목이 이미 있으면 채우지 않는다")
        for item in ("Sigma 룰 'Acme Widget RCE Attempt' 를 SIEM 에 등록한다", "YARA 룰로 파일을 검사한다", "ET Open 시그니처 배포",
                     "탐지 규칙을 적용한다", "Snort sid 41698 탐지 규칙을 배포하여 공격 시도를 탐지한다."):
            self.assertTrue(ac.is_rule_item(item), item)
        for item in ("WAF 또는 IPS 에서 공격 경로를 막는다", "관리 인터페이스 접근 제한", "Splunkd 서비스를 재시작한다"):
            self.assertFalse(ac.is_rule_item(item), item)
        # 14차 SIEM 분석 룰 — 룰 요약의 'Microsoft Sentinel (KQL) …' · 'Google SecOps (YARA-L) …' · 'Elastic (link only) …' 을 옮겨
        # 적은 항목은 탐지 방법이다. Elastic 은 제품 업데이트(우회책)와 갈라 룰을 뜻하는 말이 뒤따를 때만.
        for item in ("Microsoft Sentinel 분석 룰 'Azure WAF matching for Log4j' 를 배포한다", "Google SecOps 룰을 등록한다",
                     "KQL 헌팅 쿼리로 공격 흔적을 찾는다", "Elastic Security 룰 'Potential Git Exploitation' 을 켠다",
                     "Elastic 탐지 룰을 활성화한다", "YARA-L 룰을 SecOps 에 등록한다"):
            self.assertTrue(ac.is_rule_item(item), item)
        for item in ("Elastic Stack 을 8.15 이상으로 업데이트한다", "Elasticsearch 를 최신 판으로 올린다",
                     "SentinelOne 에이전트를 최신 판으로 올린다"):
            self.assertFalse(ac.is_rule_item(item), item)

    def test_rule_item_is_filled_only_for_real_rules(self):
        nuclei_only = "[Public detection rules found]\n- nuclei template: CVE-2026-0001.yaml\n"
        self.assertFalse(ac.has_rules(nuclei_only), "nuclei 점검 템플릿은 탐지 룰이 아니다")
        self.assertFalse(ac.has_rules(analyzer.facts_of({"id": "C"})), "none found")
        self.assertTrue(ac.has_rules(self.RULES))
        self.assertTrue(ac.has_rules(analyzer.facts_of({"id": "C"}, rules=report.rules_brief(ReportTests.RULES))))
        a, _ = self.final(nuclei_only, mitigation=["업데이트"])
        self.assertNotIn("detection", a, "룰도 단서도 없으면 칸을 두지 않는다")
        a, _ = self.final(self.RULES, mitigation=["업데이트"])
        self.assertEqual(a["detection"], [ac.DETECTION_RULES])
        many = [f"단서 {i}" for i in range(4)]
        a, stats = self.final(self.RULES, mitigation=["업데이트"], detection=many)
        self.assertEqual(a["detection"], [ac.DETECTION_RULES] + many[:3])
        self.assertEqual(stats["탐지 방법 넘침"], 1, "룰 항목을 앞에 두고 넷까지")

    def test_end_of_life_only_with_grounds(self):
        facts = "Affected products:\n- Acme Widget: 2.0 부터 2.4.1 이전"
        items = ["Acme Widget 2.4.1 이상으로 업데이트", "지원이 종료된 제품이므로 교체를 검토한다"]
        a, stats = self.final(facts, mitigation=items, exposure=["EOL 판을 쓰는지 확인한다"], detection=["단종된 장비의 로그를 본다"])
        self.assertEqual(a["mitigation"], items[:1])
        self.assertFalse({"exposure", "detection"} & set(a))
        self.assertEqual((stats["대응 방안 지움(근거 없는 지원 종료)"], stats["노출 확인 지움(근거 없는 지원 종료)"],
                          stats["탐지 방법 지움(근거 없는 지원 종료)"]), (1, 1, 1))
        # 2026-12-12 운영 분석 — 지원 종료를 말한 행의 원문 설명에 있던 근거 말
        for desc in ("NOTE: This vulnerability only affects products that are no longer supported by the maintainer.",
                     "This product line was discontinued and users were advised to use BlueZone Secure FTP instead.",
                     "The is-human plugin was made defunct in June 2008 and is no longer available for download.",
                     "Note that Trixbox Community Edition has been unsupported by the vendor since 2012.",
                     "Note: the product has not been supported since 2018 and should be removed or replaced.",
                     "This product line reached it's end of service date in March 2026.",
                     "** UNSUPPORTED WHEN ASSIGNED ** A vulnerability was found in D-Link DNS-320L."):
            a, _ = self.final(f"Description: {desc}\n{facts}", mitigation=items)
            self.assertEqual(a["mitigation"], items, desc)
        for desc in ("An unsupported option in the parser crashes the service.", "Adobe Flash Player before 10.3.183.10 allows XSS."):
            self.assertFalse(ac.eol_supported(desc), desc)

    def test_eol_item_is_filled_from_the_lifecycle_line(self):
        eol = ("[Product lifecycle (endoflife.date)]\n"
               "- Apache HTTP Server 1.3: 지원 종료(EOL 2010-02-03) — 보안 업데이트 없음 · 아직 지원되는 판: 2.4\n")
        a, stats = self.final(eol, mitigation=["업데이트", "접근 제한"])
        self.assertEqual(a["mitigation"], ["업데이트", "접근 제한", ac.EOL_MIGRATE])
        self.assertEqual(stats["EOL 항목 채움"], 1)
        a, _ = self.final(eol, mitigation=["업데이트", "지원이 끝난 1.3 판은 2.4 로 옮긴다"])
        self.assertNotIn(ac.EOL_MIGRATE, a["mitigation"], "이미 있으면 붙이지 않는다")
        a, _ = self.final(eol, mitigation=[f"조치 {i}" for i in range(5)])
        self.assertNotIn(ac.EOL_MIGRATE, a["mitigation"], "다섯 개가 다 찼으면 붙이지 않는다")
        extended = ("[Product lifecycle (endoflife.date)]\n"
                    "- Red Hat Enterprise Linux 7: 일반 지원 종료(EOL 2024-06-30) · 유료 연장 지원 중(2028-06-30까지)\n")
        self.assertFalse(ac.lifecycle_eol(extended), "유료 연장 지원 중은 지원 종료가 아니다(사이트 EOL 표시와 같다)")
        kept = ["업데이트", "일반 지원이 종료된 판은 연장 지원 계약을 확인한다"]
        a, _ = self.final(extended, mitigation=kept)
        self.assertEqual(a["mitigation"], kept, "연장 지원 줄도 일반 지원 종료의 근거다 — 채우지는 않는다")
        self.assertTrue(ac.lifecycle_eol(lifecycle_facts.format_lines(
            [{"product": "Apache HTTP Server", "cycle": "1.3", "status": "EOL", "eol_date": "2010-02-03"}])[0]),
            "수명주기 줄을 쓰는 쪽(lifecycle_facts)과 읽는 쪽의 꼴이 같다")

    def test_compact_keeps_the_new_fields(self):
        out = report.compact({"exploitation": "가" * 1500, "exposure": ["a", "", "b", "c", "d"], "detection": "글 하나",
                              "mitigation": ["m"]})
        self.assertEqual(len(out["exploitation"]), 1200)
        self.assertEqual(out["exposure"], ["a", "b", "c"])
        self.assertNotIn("detection", out, "목록이 아니면 싣지 않는다 — finalize 가 목록으로 만든다")
        self.assertEqual(report.compact({"detection": ["x" * 900] * 6})["detection"],
                         ["x" * ac.MAX_MITIGATION_TEXT] * ac.MAX_DETECTION)


class BasisTests(unittest.TestCase):
    def test_basis_keeps_only_evidence_triggers(self):
        self.assertEqual(ac.basis_of({"kev", "epss_critical", "metasploit", "poc", "cvss_critical_remote"}),
                         ["kev", "metasploit"])

    def test_outdated_when_new_evidence_appears(self):
        self.assertTrue(ac.is_outdated({"basis": ["kev"]}, {"kev", "metasploit"}, ()))
        self.assertFalse(ac.is_outdated({"basis": ["kev"]}, {"kev", "epss_critical", "poc"}, ()), "EPSS · PoC 는 근거 아님")
        self.assertFalse(ac.is_outdated({"basis": ["kev", "nuclei"]}, {"kev"}, ()), "근거가 사라진 것은 다시 만들 일이 아니다")
        # 근거를 적지 않은 예전 분석 — 새로 켜진 트리거로 본다
        self.assertTrue(ac.is_outdated({"scenario": "x"}, {"kev"}, {"kev"}))
        self.assertFalse(ac.is_outdated({"scenario": "x"}, {"kev"}, set()))
        self.assertFalse(ac.is_outdated(None, {"kev"}, {"kev"}))


class PromptTests(unittest.TestCase):
    STATE = {"id": "CVE-2026-0001", "description": "A flaw lets remote attackers run code.", "cwe": ["CWE-78"],
             "cvss": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
             "affected": [{"vendor": "Acme", "product": "Widget", "versions": "2.0 부터 2.4.1 이전"}],
             "references": ["https://acme.example/advisory", "not-a-url"],
             "is_kev": True, "kev_due_date": "2026-12-20", "ssvc_exploitation": "active", "ssvc_automatable": "yes",
             "epss": 0.93, "epss_percentile": 0.998, "has_metasploit_module": True,
             "metasploit_modules": ["exploit/linux/http/acme_rce"], "has_public_exploit": True,
             "_exploit_db_url": "https://www.exploit-db.com/exploits/1", "has_nuclei_template": True,
             "nuclei_severity": "critical", "has_poc": True, "poc_urls": ["https://github.com/x/poc"]}

    def test_facts_carry_every_evidence_group(self):
        facts = analyzer.facts_of(self.STATE, {"widget": {"Debian:12": ["2.4.1-1"]}}, ["Sigma: Acme exploit"])
        for part in ("ID: CVE-2026-0001", "CWE-78 (Improper Neutralization of Special Elements used in an OS Command",
                     "CVSS: 9.8 (CVSS:3.1/AV:N", "- Acme Widget: 2.0 부터 2.4.1 이전", "- widget: 2.4.1-1 (Debian)",
                     "- https://acme.example/advisory", "- CISA KEV: 등재 (실제 악용 확인); 미 연방기관 대응 기한 2026-12-20",
                     "- CISA SSVC 판정: 악용 진행 중\n", "CISA SSVC 판정: 악용 진행 중 · 자동화 가능\n",
                     "EPSS (30일 안에 악용될 확률): 0.93000 (백분위 0.9980)",
                     "Metasploit 모듈: exploit/linux/http/acme_rce", "Exploit-DB 등재: https://www.exploit-db.com/exploits/1",
                     "nuclei 점검 템플릿: 있음 (심각도 critical)", "공개 PoC 저장소: 1개 (예: https://github.com/x/poc)",
                     "[Public detection rules found]\n- Sigma: Acme exploit"):
            self.assertIn(part, facts)
        self.assertNotIn("not-a-url", facts)

    def test_absent_groups_say_none_not_safe(self):
        facts = analyzer.facts_of({"id": "CVE-2026-0002"})
        for part in ("[Exploitation evidence]: none reported", "[Weaponization]: none reported",
                     "[Public detection rules found]: none found", "Fixed versions (OSV / Linux distributions): none",
                     "CVSS: N/A (vector N/A)", "Description: N/A"):
            self.assertIn(part, facts)

    def test_fixed_versions_and_affected_rows_are_capped(self):
        fixes = {f"pkg{i}": {f"Distro:{j}": [f"1.{i}.{j}", "x", "y"] for j in range(6)} for i in range(12)}
        facts = analyzer.facts_of({"id": "C", "affected": [{"vendor": "V", "product": f"P{i}", "versions": "1"}
                                                           for i in range(29)]}, fixes)
        self.assertIn("- (+4 more)", facts, "영향 제품은 25줄까지")
        self.assertIn("- (+4 more packages)", facts, "패키지는 8개까지")
        # 패키지마다 서로 다른 버전 6개까지, 같은 버전을 준 배포판은 묶어서 많이 쓰인 버전부터
        self.assertIn("- pkg0: x (Distro ×6) · y (Distro ×6) · 1.0.0 (Distro) · 1.0.1 (Distro) · 1.0.2 (Distro) · "
                      "1.0.3 (Distro) (+2 more versions)\n", facts)

    def test_a_long_version_list_is_cut_at_an_item_boundary(self):
        """시스코 IOS 처럼 단일 버전 수백 개를 나열한 영향 제품 줄 — 4만 자가 지시문에 그대로 들어갔다."""
        versions = ", ".join(f"12.2({n})B (단일 버전)" for n in range(500))
        facts = analyzer.facts_of({"id": "C", "affected": [{"vendor": "Cisco", "product": "IOS", "versions": versions},
                                                           {"vendor": "A", "product": "B", "versions": "x" * 400}]})
        line = next(l for l in facts.split("\n") if l.startswith("- Cisco IOS: "))
        self.assertLess(len(line), 400)
        self.assertTrue(line.startswith("- Cisco IOS: 12.2(0)B (단일 버전), 12.2(1)B (단일 버전), "))
        self.assertRegex(line, r"\(단일 버전\), … \(\+\d+ more\)$")
        self.assertIn("- A B: " + "x" * 300 + "…\n", facts, "쉼표가 없으면 그냥 자른다")

    def test_same_fixed_version_is_grouped_so_other_versions_fit(self):
        """CVE-2021-41773 — 배포판 앞에서부터 자르면 Alpine 2.4.50-r0 만 4번 들어가고 openSUSE 2.4.51-1.1 이 빠졌다."""
        alpine = {f"Alpine:v3.{n}": ["2.4.50-r0"] for n in range(11, 26)}
        fixes = {"apache": {"Bitnami": ["2.4.50"]},
                 "apache2": {**alpine, "Debian:12": ["2.4.50-1"], "Debian:13": ["2.4.50-1"], "Debian:14": ["2.4.50-1"],
                             "openSUSE:Tumbleweed": ["2.4.51-1.1"]},
                 "traefik-3.6": {}}
        facts = analyzer.facts_of({"id": "CVE-2021-41773"}, fixes)
        self.assertIn("- apache: 2.4.50 (Bitnami)\n", facts)
        self.assertIn("- apache2: 2.4.50-r0 (Alpine ×15) · 2.4.50-1 (Debian ×3) · 2.4.51-1.1 (openSUSE)\n", facts)
        self.assertNotIn("traefik-3.6", facts, "버전이 없는 패키지는 싣지 않는다")
        stats = Counter()
        self.assertEqual(ac.check_mitigation(["Apache 2.4.51 이상으로 업데이트"], facts, stats), ["Apache 2.4.51 이상으로 업데이트"])
        self.assertEqual(analyzer.facts_of({"id": "C"}, {"x": {}}).count("Fixed versions (OSV / Linux distributions): none"), 1)

    def test_prompt_asks_for_workarounds_korean_terms_and_concrete_impact(self):
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        for part in ("3 to 5 Korean action items", "at least one workaround that reduces exposure",
                     "replace an insecure protocol such as Telnet with SSH", "signs of compromise",
                     "do not copy English phrases from the facts",
                     "service crash or outage → T1499", "encryption for ransom → T1486",
                     "Arbitrary code execution and taking control of a system are not Impact effects",
                     "is not a step; leave it out"):
            self.assertIn(part, p)
        self.assertNotIn("2 to 5 Korean action items", p)

    def test_prompt_asks_for_a_real_workaround_by_attack_vector(self):
        """2026-12-09 운영 — 반영 뒤 분석 111건 중 6건이 우회책 없이 업데이트 · 권고문을 되풀이하거나 탐지 룰만 적었다.
        2026-12-10 운영 — 40건 중 3건(Cisco SNMP)이 '권고문의 Workarounds 섹션에 있는 우회 조치를 적용' 이라고 가리키기만 했고,
        1건(CVE-2018-0155)은 우회책을 빼고 대응 방안을 2개만 냈다."""
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        for part in ("no two items say the same thing", "Cite the advisory only in this item",
                     "a different action from the update",
                     "Repeating the update or the advisory is not a workaround, and neither is a detection rule",
                     "Pointing to the advisory's workaround section is not one either — write the action itself",
                     "when the facts name no specific mitigation, use the matching line below rather than leaving the workaround out",
                     "AV:N — restrict network access", "AV:A — restrict access from the adjacent network",
                     "AV:L — limit local logins and running untrusted programs to trusted users",
                     "AV:P — restrict physical access", "UI:R — block or restrict opening the untrusted file",
                     "If the description in the facts names a mitigation or configuration change, use it"):
            self.assertIn(part, p)

    def test_prompt_keeps_exploitation_sources_apart(self):
        """2026-12-09 운영 — 5번 규칙의 한국어 예시('미 연방기관 대응 기한')를 VulnCheck KEV 행에 옮겨 썼다."""
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        for part in ("VulnCheck KEV is a separate catalog run by the company VulnCheck",
                     "it is not a U.S. government list and has no due date",
                     "Mention a due date or the U.S. government only when the CISA KEV line is present",
                     "(e.g. the CISA KEV due date, ransomware use)"):
            self.assertIn(part, p)
        self.assertNotIn("미 연방기관", p, "지시문에는 옮겨 쓸 한국어 예시를 두지 않는다(근거 줄에만 있다)")
        self.assertNotIn("the KEV due date", p)

    def test_prompt_has_no_korean_examples_to_copy(self):
        """모델은 지시문의 한국어 예시를 그대로 옮긴다 — 5번 규칙 '미 연방기관 대응 기한'(VulnCheck KEV 행, 2026-12-09) ·
        7번 규칙 '로컬 접근 권한이 있는'(2026-12-10). 지시문의 한국어는 그대로 써야 하는 출력 문구 · 용어 안내 · 출력 틀뿐이다.
        새 한국어 문구가 꼭 필요하면 옮겨 써도 되는 것인지 따져 보고 여기에 더한다."""
        allowed = {
            "추정",                                       # 2번 규칙 — "[추정]" 표시를 그대로 쓴다
            "제조사 권고문의 수정 버전",                   # 4번 규칙 — 근거에 없는 버전 대신 쓰는 문구
            "이상으로 업데이트",                           # 대응 방안 첫 항목 꼴 "X 이상으로 업데이트"
            "한국어", "한국어 한 문장 또는 빈 문자열",       # [Language] · 출력 틀
            "인젝션", "버퍼 오버플로우", "완충 범람",         # 용어 안내(써도 되는 음역 · 쓰면 안 되는 직역)
        }
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        found = set(re.findall(r"[가-힣](?:[가-힣 ]*[가-힣])?", p))
        self.assertEqual(found - allowed, set(), "지시문에 옮겨 쓸 한국어 예시가 생겼다")

    def test_prompt_has_no_three_stage_quota_and_lists_tactics(self):
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("FACTS-HERE")
        self.assertIn("FACTS-HERE", p)
        self.assertIn("1 to 4 steps, only as many as the facts support", p)
        self.assertNotIn("AT LEAST 3", p)
        self.assertIn("Stealth, Defense Impairment", p)
        self.assertIn('"attack_steps"', p)
        for name in T.tactics.values():
            self.assertIn(name, p, "표의 전술 이름 그대로")

    def test_answer_shape_check(self):
        an = analyzer.Analyzer.__new__(analyzer.Analyzer)
        good = {"root_cause": "a", "impact": "b", "mitigation": [], "attack_steps": [{"tactic": "Execution", "description": "c"}]}
        self.assertTrue(an._validate_analysis_result(good))
        for bad in ({**good, "attack_steps": []}, {**good, "attack_steps": [{"tactic": "", "description": "c"}]},
                    {**good, "root_cause": ""}, {**good, "mitigation": "x"}, {"root_cause": "a", "scenario": "old"}, []):
            self.assertFalse(an._validate_analysis_result(bad), bad)

    def test_prompt_asks_for_the_second_stage_fields(self):
        """13차 — 악용 현황은 따로 칸(영향에 되풀이하지 않기) · 대응 방안은 '지금 할 일' 순서 · 노출 확인 · 탐지 방법 · 지원 종료 근거."""
        p = analyzer.Analyzer.__new__(analyzer.Analyzer)._build_analysis_prompt("F")
        for part in ("8. Say that a product or release is end of life only when [Product lifecycle] lists it as EOL",
                     "Do not repeat the exploitation status here — the exploitation field carries it",
                     "5. mitigation — what the reader should do now: 3 to 5 Korean action items in the order below",
                     "If [Product lifecycle] lists an affected release as EOL, one item to move to a release that is still supported",
                     "Detection rules do not belong here — put them in detection.",
                     "6. exposure — 1 to 3 Korean items", "Do not write shell commands, file paths or settings that the facts do not mention",
                     "7. detection — 0 to 4 Korean items", "Never invent rule names or SID numbers",
                     "Return an empty list when the facts support nothing specific",
                     '"exposure": ["한국어"]', '"detection": ["한국어"]'):
            self.assertIn(part, p)
        for old in ("one item to deploy or check them", "begin with the exploitation status"):
            self.assertNotIn(old, p, "탐지 룰은 탐지 방법 칸으로, 악용 현황은 영향 칸에서 빠졌다")
        self.assertLess(p.index("5. mitigation"), p.index("6. exposure"))
        self.assertLess(p.index("6. exposure"), p.index("7. detection"))


@unittest.skipUnless("_real_genai" in globals(), "google-genai 가 없으면(대역) 설정 객체를 볼 수 없다")
class AnalyzerSettingsTests(unittest.TestCase):
    """분석 생각 설정 — 운영은 모델별 설정(15차: 3.5 medium · 출력 8,192, 3.1 기본값), 시험(analysis_trial)이 준 값은 모든 모델에."""

    M35, M31 = "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"

    def make(self, level=None, limit=None):
        an = analyzer.Analyzer.__new__(analyzer.Analyzer)
        an.thinking_level, an.max_output_tokens, an.last_meta = level, limit, {}
        an.models = tuple(analyzer.config.ANALYSIS_MODELS)
        return an

    @staticmethod
    def level_of(cfg):
        tc = cfg.thinking_config
        return None if tc is None else str(getattr(tc.thinking_level, "value", tc.thinking_level)).lower()

    def test_deployed_settings_per_model(self):
        """반영 상태를 지킨다 — 두 모델 모두 시험으로 medium · 출력 8,192(결정 기록 2026-12-13 15차 · 16차)."""
        params = analyzer.config.ANALYSIS_PARAMS
        self.assertEqual(params["by_model"], {self.M35: {"thinking_level": "medium", "max_output_tokens": 8192},
                                              self.M31: {"thinking_level": "medium", "max_output_tokens": 8192}})
        self.assertEqual((params["thinking_level"], params["max_output_tokens"]), (None, 4096))
        an = self.make()
        for model in (self.M35, self.M31):
            cfg = an._generate_config(model)
            self.assertEqual((self.level_of(cfg), cfg.max_output_tokens), ("medium", 8192))
            self.assertEqual(an._label(model), f"{model} 생각 medium · 출력 8192")
        self.assertEqual(an.settings_for("other-model"), (None, 4096), "설정이 없는 모델은 보내지 않는다(모델 기본값)")
        self.assertIsNone(an._generate_config("other-model").thinking_config)
        self.assertEqual(an._label("other-model"), "other-model 생각 기본값 · 출력 4096")

    def test_trial_values_apply_to_every_model(self):
        an = self.make("high", 16384)
        for model in (self.M35, self.M31):
            cfg = an._generate_config(model)
            self.assertEqual((self.level_of(cfg), cfg.max_output_tokens), ("high", 16384))
        self.assertEqual(self.make("minimal").settings_for(self.M35), ("minimal", 8192), "단계만 주면 출력 한도는 모델 설정")
        self.assertEqual(self.make("low").settings_for("other-model"), ("low", 4096))

    def test_each_call_uses_its_own_models_settings(self):
        seen = []

        def reply(**k):
            seen.append((k["model"], self.level_of(k["config"]), k["config"].max_output_tokens))
            return types.SimpleNamespace(text="{깨진 답", usage_metadata=None, candidates=[])
        an = self.make()
        an.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=reply))
        limits = analyzer.rate_limit_manager
        own = {self.M35: {"thinking_level": "medium", "max_output_tokens": 8192},
               self.M31: {"thinking_level": "low", "max_output_tokens": 2048}}
        with mock.patch.dict(analyzer.config.ANALYSIS_PARAMS, {"by_model": own}), \
                mock.patch.object(limits, "is_rpd_exhausted", return_value=False), \
                mock.patch.object(limits, "check_and_wait", return_value=True), mock.patch.object(limits, "record_call"):
            self.assertEqual(an.analyze_cve({"id": "CVE-1"}, "FACTS"), {})
        self.assertEqual(seen, [(self.M35, "medium", 8192), (self.M31, "low", 2048)], "3.5 가 못 하면 3.1 은 제 설정으로")

    def test_meta_of_a_response(self):
        resp = types.SimpleNamespace(
            usage_metadata=types.SimpleNamespace(prompt_token_count=1200, candidates_token_count=800,
                                                 thoughts_token_count=None, total_token_count=2000),
            candidates=[types.SimpleNamespace(finish_reason=types.SimpleNamespace(name="MAX_TOKENS"))])
        meta = analyzer.Analyzer._meta_of(resp, time.time() - 1.5, "m1")
        self.assertEqual({k: meta[k] for k in ("model", "prompt", "output", "thoughts", "total", "finish")},
                         {"model": "m1", "prompt": 1200, "output": 800, "thoughts": None, "total": 2000, "finish": "MAX_TOKENS"})
        self.assertGreaterEqual(meta["seconds"], 1.5)
        self.assertEqual(analyzer.Analyzer._meta_of(types.SimpleNamespace(), time.time(), "m")["finish"], "")

    def test_last_meta_records_a_parse_failure_and_an_error(self):
        an = self.make("high")
        reply = types.SimpleNamespace(text="{깨진 답", usage_metadata=None,
                                      candidates=[types.SimpleNamespace(finish_reason="MAX_TOKENS")])
        an.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=lambda **k: reply))
        limits = analyzer.rate_limit_manager
        with mock.patch.object(limits, "is_rpd_exhausted", return_value=False), \
                mock.patch.object(limits, "check_and_wait", return_value=True), mock.patch.object(limits, "record_call"):
            self.assertIsNone(an._analyze_with_gemini({"id": "C"}, "p", "m1", "k1"))
            self.assertEqual((an.last_meta["parsed"], an.last_meta["finish"], an.last_meta["model"]), (False, "MAX_TOKENS", "m1"))

            def refuse(**k):
                raise RuntimeError("400 INVALID_ARGUMENT: thinking level is not supported")
            an.gemini_client = types.SimpleNamespace(models=types.SimpleNamespace(generate_content=refuse))
            with mock.patch.object(analyzer, "gemini_error_kind", return_value="other"):
                self.assertIsNone(an._analyze_with_gemini({"id": "C"}, "p", "m1", "k1"))
        self.assertEqual(an.last_meta, {"model": "m1", "error": "other: 400 INVALID_ARGUMENT: thinking level is not supported"})


class ReportTests(unittest.TestCase):
    RULES = {"sigma": {"engine": "sigma", "url": "https://github.com/SigmaHQ/sigma/blob/master/rules/x.yml",
                       "code": "title: Acme Widget RCE Attempt\nid: 1"},
             "network": [{"engine": "suricata7", "source": "et-open",
                          "code": 'alert http any any -> any any (msg:"ET EXPLOIT Acme RCE"; sid:2059001; rev:1;)'},
                         {"engine": "snort3", "source": "et-open",
                          "code": 'alert http any any -> any any (msg:"ET EXPLOIT Acme RCE"; sid:2059001; rev:1;)'}],
             "yara": None, "splunk": None,
             "nuclei": {"engine": "nuclei", "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-0001.yaml",
                        "link_only": True}}

    def test_rules_brief(self):
        self.assertEqual(report.rules_brief(self.RULES), [
            "Sigma: Acme Widget RCE Attempt",
            "Suricata · Snort (ET Open) sid 2059001: ET EXPLOIT Acme RCE",
            "nuclei template: CVE-2026-0001.yaml"])
        self.assertEqual(report.rules_brief(None), [])

    def test_rules_are_searched_first_and_reach_the_prompt(self):
        order, seen = [], {}

        class FakeRules:
            def search_public_only(self, cve_id):
                order.append("rules")
                return ReportTests.RULES, True

        class FakeAnalyzer:
            def analyze_cve(self, cve, facts):
                order.append("analyze")
                seen["facts"] = facts
                return {"root_cause": "원인", "exploitation": "", "impact": "영향", "mitigation": ["Widget 2.4.1 이상으로", "Widget 9.9.9 로"],
                        "attack_steps": [step("Initial Access", "T1190", "요청"), step("Impact", "T1068", "장악")]}

        state = {"id": "CVE-2026-0001", "is_kev": True, "has_metasploit_module": True,
                 "affected": [{"vendor": "Acme", "product": "Widget", "versions": "2.4.1 이전"}]}
        lifecycle = ["- Acme Widget 2.4: 지원 종료(EOL 2025-01-01) — 보안 업데이트 없음 · 아직 지원되는 판: 3.0"]
        fixes = {"widget": {"Debian:12": ["2.4.1-1"]}}
        with mock.patch.object(report, "RuleManager", FakeRules), mock.patch.object(report, "Analyzer", FakeAnalyzer), \
                mock.patch.object(report, "rule_manager_index_ok", return_value=True), \
                mock.patch.object(report.package_index, "fixes_for", return_value=fixes), \
                mock.patch.object(report.lifecycle_facts, "lines_for", return_value=lifecycle) as lines_for:
            analysis, rules_info = report.make_analysis(state, "이유")
        self.assertEqual(order, ["rules", "analyze"])
        lines_for.assert_called_once_with(state, fixes)
        self.assertIn("Sigma: Acme Widget RCE Attempt", seen["facts"])
        self.assertIn("- widget: 2.4.1-1 (Debian)", seen["facts"])
        self.assertIn("[Product lifecycle (endoflife.date)]\n" + lifecycle[0], seen["facts"])
        self.assertEqual(rules_info["has_official"], True)
        self.assertEqual(analysis["rule"], ac.ANALYSIS_RULE)
        self.assertEqual(analysis["basis"], ["kev", "metasploit"])
        self.assertEqual(analysis["exploitation"], "CISA KEV 등재.")
        self.assertNotIn("실제 악용", analysis["scenario"])
        self.assertIn("**영향(Impact)** – 장악.", analysis["scenario"], "전술이 어긋난 T1068 은 번호만 지웠다")
        self.assertEqual(analysis["mitigation"], ["Widget 2.4.1 이상으로", ac.COMPROMISE_CHECK, ac.EOL_MIGRATE],
                         "수명주기 줄이 지원 종료라 지원되는 판으로 옮기는 항목이 붙는다")
        self.assertEqual(analysis["detection"], [ac.DETECTION_RULES], "찾은 룰이 있으니 탐지 룰 항목이 붙는다")
        self.assertNotIn("exposure", analysis, "모델이 비워 낸 칸은 두지 않는다")

    def test_lifecycle_unknown_or_unavailable(self):
        """수명주기 판정을 못 하면(None) 근거에 칸을 두지 않고, 이어진 판이 없으면([]) '모름' 으로 적는다(지원 중이라는 뜻이 아니다)."""
        self.assertNotIn("[Product lifecycle", analyzer.facts_of({"id": "C"}, lifecycle=None))
        self.assertIn("[Product lifecycle (endoflife.date)]: not matched (unknown — not proof that it is supported)",
                      analyzer.facts_of({"id": "C"}, lifecycle=[]))

    def test_no_table_or_no_answer_makes_nothing(self):
        with mock.patch.object(report.analysis_check, "table", return_value=None):
            self.assertEqual(report.make_analysis({"id": "C"}, ""), (None, None))

        class Empty:
            def analyze_cve(self, cve, facts):
                return {}

        class NoRules:
            def search_public_only(self, cve_id):
                return {}, True

        with mock.patch.object(report, "RuleManager", NoRules), mock.patch.object(report, "Analyzer", Empty), \
                mock.patch.object(report, "rule_manager_index_ok", return_value=True), \
                mock.patch.object(report.package_index, "fixes_for", return_value={}), \
                mock.patch.object(report.lifecycle_facts, "lines_for", return_value=None):
            self.assertEqual(report.make_analysis({"id": "C"}, ""), (None, None))

    def test_long_scenario_is_not_cut_mid_line(self):
        steps = [step("Initial Access", "T1190", "가" * 400)] * 4
        a, _ = ac.finalize({"root_cause": "r", "impact": "i", "mitigation": [], "attack_steps": steps,
                            "exploitation": "나" * 400}, {"is_kev": True}, "", T)
        self.assertLessEqual(len(a["scenario"]), report._MAX_SCENARIO)
        self.assertEqual(report.compact(a)["scenario"], a["scenario"])


def _decision(triggers, new=()):
    return risk.Decision(alert=bool(new), tier="T0", triggers=frozenset(triggers), new_triggers=frozenset(new), reason="")


class PipelineStaleTests(unittest.TestCase):
    def mark(self, analysis, triggers, new=()):
        clean = {"analysis": analysis}
        pipeline._mark_outdated_analysis("CVE-1", clean, _decision(triggers, new))
        return clean["analysis"]

    def test_new_evidence_marks_stale_and_clears_failures(self):
        a = self.mark({"scenario": "x", "rule": 2, "basis": ["kev"], "refresh_failed": 2}, {"kev", "metasploit"})
        self.assertEqual(a, {"scenario": "x", "rule": 2, "basis": ["kev"], "stale": True})

    def test_no_new_evidence_leaves_it_alone(self):
        a = {"scenario": "x", "rule": 2, "basis": ["kev"]}
        self.assertIs(self.mark(a, {"kev", "epss_critical"}), a)
        self.assertEqual(self.mark(None, {"kev"}, {"kev"}), None)

    def test_old_analysis_uses_newly_fired_triggers(self):
        self.assertTrue(self.mark({"scenario": "x"}, {"kev", "nuclei"}, {"nuclei"})["stale"])
        self.assertNotIn("stale", self.mark({"scenario": "x"}, {"kev"}, ()))

    def test_given_up_stale_analysis_gets_another_chance_only_on_fresh_evidence(self):
        gave_up = {"scenario": "x", "stale": True, "refresh_failed": 3, "basis": ["kev"]}
        self.assertEqual(self.mark(dict(gave_up), {"kev", "metasploit"}, ()), gave_up, "같은 근거로는 그대로")
        self.assertNotIn("refresh_failed", self.mark(dict(gave_up), {"kev", "metasploit"}, {"metasploit"}))

    def test_save_carries_the_mark(self):
        saved = {}

        class DB:
            def upsert_cve(self, payload):
                saved.update(payload)
                return True

        state = {"id": "CVE-1", "is_kev": True, "has_nuclei_template": True,
                 "analysis": {"scenario": "x", "rule": 2, "basis": ["kev"]}}
        decision = risk.decide(state, {"fired_triggers": ["kev"]})
        self.assertTrue(pipeline._save(DB(), state, decision, {"fired_triggers": ["kev"]}, alerted=False))
        self.assertTrue(saved["last_alert_state"]["analysis"]["stale"])
        self.assertNotIn("stale", state["analysis"], "넘겨받은 상태는 고치지 않는다")


def _store():
    return TursoStore(url="libsql://test", auth_token="t")


def _ago(days):
    """지금부터 days 일 전(ISO) — 다시 만들기 줄은 사이트에 보이는 행(최근 SITE_DAYS 일 안에 저장)만 본다."""
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()


def _put(db, cve_id, tier="T0", kev=False, analysis=None, saved_days_ago=1):
    st = {"id": cve_id, "tier": tier, "published": "2026-01-01", "is_kev": kev}
    if analysis is not None:
        st["analysis"] = analysis
    db.upsert_cve({"id": cve_id, "is_kev": kev, "last_alert_state": st, "updated_at": _ago(saved_days_ago)})


class RefreshQueueTests(unittest.TestCase):
    def setUp(self):
        self.db = _store()
        _put(self.db, "CVE-A-old-T1", "T1", analysis={"scenario": "x"})
        _put(self.db, "CVE-B-old-KEV", "T0", kev=True, analysis={"scenario": "x"})
        _put(self.db, "CVE-C-old-T0", "T0", analysis={"scenario": "x"})
        _put(self.db, "CVE-D-new", "T0", kev=True, analysis={"scenario": "x", "rule": ac.ANALYSIS_RULE, "basis": ["kev"]})
        _put(self.db, "CVE-E-stale-T1", "T1", analysis={"scenario": "x", "rule": 2, "stale": True})
        _put(self.db, "CVE-F-old-T2", "T2", analysis={"scenario": "x"})
        _put(self.db, "CVE-G-none", "T0")
        _put(self.db, "CVE-H-gave-up", "T0", kev=True, analysis={"scenario": "x", "stale": True, "refresh_failed": 3})
        _put(self.db, "CVE-I-failed-once", "T0", kev=True, analysis={"scenario": "x", "refresh_failed": 1})
        # 앞 판(2 · 3) — 예전 판(1)을 다 한 뒤에, 판이 낮은 것부터 다시 만든다
        _put(self.db, "CVE-J-rule2-KEV", "T0", kev=True, analysis={"scenario": "x", "rule": 2, "basis": ["kev"]})
        _put(self.db, "CVE-K-rule3-KEV", "T0", kev=True, analysis={"scenario": "x", "rule": 3, "basis": ["kev"]})
        # 사이트에 안 보이는 행(최근 SITE_DAYS 일 안에 저장되지 않았고 공개 룰 · KEV 도 아님) — 줄 맨 앞(근거 바뀜 · 예전 판)이어도
        # 다시 만들지 않는다
        _put(self.db, "CVE-0-hidden-stale", "T0", analysis={"scenario": "x", "stale": True},
             saved_days_ago=SITE_DAYS + 5)
        _put(self.db, "CVE-0-hidden-old-T0", "T0", analysis={"scenario": "x"}, saved_days_ago=SITE_DAYS + 5)
        # KEV 는 창 밖이어도 사이트에 보인다(2026-12 11차) — 다시 만든다
        _put(self.db, "CVE-P-pinned-old-KEV", "T0", kev=True, analysis={"scenario": "x"}, saved_days_ago=SITE_DAYS + 5)

    def test_order_is_stale_then_old_kev_t0_t1(self):
        rows = self.db.get_analysis_refresh_candidates(limit=10, rule=ac.ANALYSIS_RULE)
        self.assertEqual([r["id"] for r in rows],
                         ["CVE-E-stale-T1", "CVE-B-old-KEV", "CVE-I-failed-once", "CVE-P-pinned-old-KEV", "CVE-C-old-T0",
                          "CVE-A-old-T1", "CVE-J-rule2-KEV", "CVE-K-rule3-KEV"])
        self.assertEqual([r["id"] for r in self.db.get_analysis_refresh_candidates(limit=2, rule=ac.ANALYSIS_RULE)],
                         ["CVE-E-stale-T1", "CVE-B-old-KEV"])
        self.assertEqual(self.db.count_analysis_refresh(ac.ANALYSIS_RULE), {"stale": 1, "old": 7})
        self.assertEqual(self.db.count_analysis_refresh(ac.ANALYSIS_RULE, cap=2), {"stale": 1, "old": 1})

    def test_rows_the_site_does_not_show_are_left_out(self):
        """2026-12-09 운영 — 사이트는 최근 90일 안에 저장된 행만 싣는데, 다시 만들기는 안 보이는 행(KEV T0 345 등)도 줄에 두었다.
        2026-12 11차부터 KEV · 공개 룰 행은 창 밖이어도 사이트에 보여 다시 만든다 — 안 보이는 행만 뺀다."""
        ids = [r["id"] for r in self.db.get_analysis_refresh_candidates(limit=20, rule=ac.ANALYSIS_RULE)]
        self.assertNotIn("CVE-0-hidden-stale", ids)
        self.assertNotIn("CVE-0-hidden-old-T0", ids)
        self.assertIn("CVE-P-pinned-old-KEV", ids)
        wider = [r["id"] for r in self.db.get_analysis_refresh_candidates(limit=20, rule=ac.ANALYSIS_RULE,
                                                                          days=SITE_DAYS + 10)]
        self.assertEqual(wider[:2], ["CVE-0-hidden-stale", "CVE-E-stale-T1"], "기간 안에 들면 원래 순서대로 줄에 선다")
        self.assertEqual(self.db.count_analysis_refresh(ac.ANALYSIS_RULE, days=SITE_DAYS + 10), {"stale": 2, "old": 8})

    def test_the_window_is_the_sites(self):
        """사이트에 실리는 기간(export)과 다시 만들기의 기간이 갈라지지 않게 — 기본값이 모두 SITE_DAYS 다."""
        import export_dashboard_data as ex
        for fn in (ex.export_cves, ex.live_ids, ex.merge_exports, TursoStore.export_rows, TursoStore.live_ids,
                   TursoStore.get_analysis_refresh_candidates, TursoStore.count_analysis_refresh):
            self.assertEqual(inspect.signature(fn).parameters["days"].default, SITE_DAYS, fn.__qualname__)
        self.assertIn("CVE-A-old-T1", self.db.live_ids())
        self.assertNotIn("CVE-0-hidden-old-T0", self.db.live_ids(), "사이트에 안 보이는 행 = 다시 만들지 않는 행")
        self.assertIn("CVE-P-pinned-old-KEV", self.db.live_ids(), "KEV 는 창 밖이어도 보이는 행 = 다시 만드는 행")

    def test_query_walks_the_new_index(self):
        plan = self.db._query("EXPLAIN QUERY PLAN SELECT id FROM cves WHERE " + TursoStore._REFRESH_WHERE +
                              " ORDER BY analysis_rule, is_kev DESC, tier LIMIT 5", (2, _ago(SITE_DAYS)))
        text = " ".join(str(r[-1]) for r in plan)
        self.assertIn("idx_cves_analysis_rule", text)
        self.assertNotIn("idx_cves_updated_at", text, "updated_at 인덱스로 90일 치를 다 읽지 않는다")
        self.assertNotIn("TEMP B-TREE", text, "인덱스 순서대로 읽고 멈춘다(정렬하려고 전부 읽지 않는다)")

    def test_a_later_rule_makes_todays_analyses_old(self):
        ids = [r["id"] for r in self.db.get_analysis_refresh_candidates(limit=10, rule=ac.ANALYSIS_RULE + 1)]
        self.assertIn("CVE-D-new", ids)


OLD_CVES = """
CREATE TABLE cves (
    id TEXT PRIMARY KEY, cvss_score REAL NOT NULL DEFAULT 0, epss_score REAL NOT NULL DEFAULT 0,
    is_kev INTEGER NOT NULL DEFAULT 0, last_alert_state TEXT, last_alert_at TEXT,
    has_official_rules INTEGER NOT NULL DEFAULT 0, rules_snapshot TEXT, last_rule_check_at TEXT, updated_at TEXT,
    has_vendor INTEGER NOT NULL DEFAULT 0,
    tier TEXT GENERATED ALWAYS AS (json_extract(last_alert_state, '$.tier')) VIRTUAL,
    published TEXT GENERATED ALWAYS AS (json_extract(last_alert_state, '$.published')) VIRTUAL,
    has_analysis INTEGER GENERATED ALWAYS AS (json_extract(last_alert_state, '$.analysis') IS NOT NULL) VIRTUAL
)"""


class SchemaMigrationTests(unittest.TestCase):
    def test_old_table_gets_the_column_and_index_once(self):
        conn = sqlite3.connect(":memory:")
        conn.execute(OLD_CVES)
        conn.execute("INSERT INTO cves (id, last_alert_state) VALUES ('CVE-1', ?)",
                     (json.dumps({"tier": "T0", "analysis": {"scenario": "x"}}),))
        conn.commit()
        turso_schema.apply(conn)
        turso_schema.apply(conn)
        cols = [r[1] for r in conn.execute("PRAGMA table_xinfo(cves)").fetchall()]
        self.assertEqual(cols.count("analysis_rule"), 1)
        self.assertIn("idx_cves_analysis_rule", turso_schema.indexes(conn))
        self.assertEqual(conn.execute("SELECT analysis_rule FROM cves").fetchone()[0], 1, "예전 분석 = 1")

    def test_new_table_has_it_from_the_start(self):
        conn = sqlite3.connect(":memory:")
        turso_schema.apply(conn)
        for analysis, want in [(None, None), ({"x": 1}, 1), ({"rule": 2}, 2), ({"rule": 2, "stale": True}, 0),
                               ({"stale": True, "refresh_failed": 3}, None), ({"refresh_failed": 2}, 1)]:
            st = {"tier": "T0"} if analysis is None else {"tier": "T0", "analysis": analysis}
            conn.execute("DELETE FROM cves")
            conn.execute("INSERT INTO cves (id, last_alert_state) VALUES ('C', ?)", (json.dumps(st),))
            self.assertEqual(conn.execute("SELECT analysis_rule FROM cves").fetchone()[0], want, analysis)

    def test_a_failing_migration_does_not_stop_the_connection(self):
        real = sqlite3.connect(":memory:")
        real.execute(OLD_CVES)

        class Conn:
            def execute(self, sql, *a):
                if sql.startswith("ALTER TABLE"):
                    raise sqlite3.OperationalError("not supported here")
                return real.execute(sql, *a)

            def commit(self):
                real.commit()

            def rollback(self):
                real.rollback()

        with self.assertLogs("Argus", level="WARNING") as logs:
            turso_schema.apply(Conn())
        self.assertIn("analysis_rule", "\n".join(logs.output))
        db_cols = [r[1] for r in real.execute("PRAGMA table_xinfo(cves)").fetchall()]
        self.assertNotIn("analysis_rule", db_cols)


class RefreshLaneTests(unittest.TestCase):
    def setUp(self):
        self.db = _store()
        self.calls = []
        _put(self.db, "CVE-1", "T0", kev=True, analysis={"scenario": "old", "refresh_failed": 1})
        _put(self.db, "CVE-2", "T1", analysis={"scenario": "old"})
        _put(self.db, "CVE-3", "T1", analysis={"scenario": "old"})
        self.headroom = mock.patch.object(main.rate_limit_manager, "daily_headroom", return_value=500)
        self.headroom.start()
        self.addCleanup(self.headroom.stop)
        old_on = mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_old": True})  # 아래 검사는 예전 판까지 다시 만든다
        old_on.start()
        self.addCleanup(old_on.stop)

    def run_lane(self, answer):
        def fake(state, reason):
            self.calls.append(state["id"])
            return answer(state)
        with mock.patch.object(main, "make_analysis", side_effect=fake), \
                mock.patch.object(main.rate_limit_manager, "is_rpd_exhausted", return_value=False):
            return main.refresh_reports(self.db, time.time() + 60)

    def analysis(self, cve_id):
        return self.db.get_cve(cve_id)["last_alert_state"]["analysis"]

    @staticmethod
    def ok(st, text="n"):
        """모델이 잘 답했을 때 make_analysis 가 돌려주는 모양 — 근거는 그 상태의 근거 트리거."""
        return {"scenario": text, "rule": ac.ANALYSIS_RULE, "basis": ac.basis_of(risk.evaluate(st).triggers)}, None

    def test_regenerates_in_order_and_requests_export(self):
        made = self.run_lane(lambda st: self.ok(st, f"new {st['id']}"))
        self.assertEqual((made, self.calls), (3, ["CVE-1", "CVE-2", "CVE-3"]))
        self.assertEqual(self.analysis("CVE-1"), {"scenario": "new CVE-1", "rule": ac.ANALYSIS_RULE, "basis": ["kev"]})
        self.assertTrue(self.db.has_full_export_flag())
        self.assertEqual(self.db.get_analysis_refresh_candidates(10, ac.ANALYSIS_RULE), [])

    def test_reserve_and_cap(self):
        with mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_reserve": 1000}):
            self.assertEqual(self.run_lane(self.ok), 0)
        self.assertEqual(self.calls, [], "새 알림 몫만 남았으면 하나도 하지 않는다")
        with mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_per_run": 2}):
            self.run_lane(self.ok)
        self.assertEqual(self.calls, ["CVE-1", "CVE-2"])
        with mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_reserve": 1000 - 1}):
            self.calls.clear()
            self.run_lane(self.ok)
        self.assertEqual(self.calls, ["CVE-3"], "한도 1,000 - 남김 999 = 1건")

    def test_failures_are_counted_and_three_in_a_row_stop_the_run(self):
        self.assertEqual(self.run_lane(lambda st: (None, None)), 0)
        self.assertEqual(self.calls, ["CVE-1", "CVE-2", "CVE-3"])
        self.assertEqual(self.analysis("CVE-1"), {"scenario": "old", "refresh_failed": 2})
        self.assertEqual(self.analysis("CVE-2"), {"scenario": "old", "refresh_failed": 1})
        _put(self.db, "CVE-4", "T1", analysis={"scenario": "old"})
        self.calls.clear()
        self.run_lane(lambda st: (None, None))
        self.assertEqual(self.calls, ["CVE-1", "CVE-2", "CVE-3"], "잇달아 3건 실패하면 그 회차는 멈춘다")
        self.calls.clear()
        self.run_lane(lambda st: (None, None))
        self.assertNotIn("CVE-1", self.calls, "세 번 실패한 분석은 줄에서 빠진다")

    def test_evidence_that_arrives_during_the_analysis_leaves_it_stale(self):
        def answer(st):
            if st["id"] == "CVE-2":   # 분석하는 사이 fast-lane 이 Metasploit 모듈을 저장했다
                cur = self.db.get_cve("CVE-2")["last_alert_state"]
                self.db.upsert_cve({"id": "CVE-2", "is_kev": False, "updated_at": _ago(0),
                                    "last_alert_state": {**cur, "has_metasploit_module": True}})
            return self.ok(st)
        self.run_lane(answer)
        self.assertTrue(self.analysis("CVE-2")["stale"])
        self.assertNotIn("stale", self.analysis("CVE-3"))
        self.assertEqual([r["id"] for r in self.db.get_analysis_refresh_candidates(10, ac.ANALYSIS_RULE)], ["CVE-2"])

    def test_missing_attack_table_skips_without_counting_failures(self):
        """2026-12-08 운영 — 표를 docs/data/ 에 둬 분석이 0건이었고, 다시 만들기가 맨 앞 3건에 실패 횟수를 적었다."""
        with mock.patch.object(main.analysis_check, "table", return_value=None):
            with self.assertLogs("Argus", level="ERROR") as logs:
                self.assertEqual(self.run_lane(lambda st: (None, None)), 0)
                self.assertEqual(main.backfill_reports(self.db, time.time() + 60), 0)
        self.assertEqual(self.calls, [], "행마다 시도하지 않는다")
        self.assertIn("data/attack_techniques.json", "\n".join(logs.output))
        for cve_id in ("CVE-1", "CVE-2", "CVE-3"):
            self.assertEqual(self.analysis(cve_id).get("refresh_failed"), 1 if cve_id == "CVE-1" else None,
                             "CVE 탓이 아니므로 실패 횟수를 적지 않는다(CVE-1 의 1 은 원래 있던 값)")

    def test_store_error_skips_the_run(self):
        with mock.patch.object(self.db, "get_analysis_refresh_candidates", side_effect=StoreError("no such column")):
            self.assertEqual(self.run_lane(lambda st: ({"scenario": "n"}, None)), 0)
        self.assertEqual(self.calls, [])

    def test_old_rule_regeneration_can_be_switched_off(self):
        """13차 반영 — 예전 판 다시 만들기를 끄면 근거가 바뀐 분석만 다시 만든다(생각 설정 시험이 1차 모델 한도를 쓸 수 있게)."""
        _put(self.db, "CVE-4", "T1", analysis={"scenario": "old", "rule": 2, "stale": True})
        _put(self.db, "CVE-5", "T0", analysis={"scenario": "new", "rule": ac.ANALYSIS_RULE, "basis": [], "stale": True})
        with mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_old": False}), \
                self.assertLogs("Argus", level="INFO") as logs:
            made = self.run_lane(lambda st: self.ok(st, f"new {st['id']}"))
        self.assertEqual((made, sorted(self.calls)), (2, ["CVE-4", "CVE-5"]), "근거가 바뀐 분석은 판과 상관없이 다시 만든다")
        self.assertEqual([self.analysis(c)["scenario"] for c in ("CVE-1", "CVE-2", "CVE-3")], ["old", "old", "old"], "예전 판은 그대로")
        self.assertIn("근거 바뀜 2건 남음 · 예전 판 다시 만들기는 꺼 둠(analysis_refresh_old)", "\n".join(logs.output))
        with mock.patch.dict(main.config.PERFORMANCE, {"analysis_refresh_old": False}), \
                self.assertLogs("Argus", level="INFO") as logs:
            self.assertEqual(self.run_lane(self.ok), 0)
        self.assertIn("대상 없음 · 예전 판 다시 만들기는 꺼 둠", "\n".join(logs.output), "남은 것은 예전 판뿐 — 이번 회차는 쉰다")


class RefreshSettingTests(unittest.TestCase):
    def test_deployed_setting_regenerates_old_rule_analyses(self):
        """반영 상태를 지킨다 — 생각 설정 시험(analysis_trial)으로 두 모델의 생각 설정을 정한 뒤 16차에 켰다. 17차에 다시 만들기를
        bulk-lane 맨 끝으로 옮기고 회차당 상한을 100 으로 올렸다(결정 기록 2026-12-13 · 2026-12-14)."""
        self.assertIs(main.config.PERFORMANCE["analysis_refresh_old"], True)
        self.assertEqual(main.config.PERFORMANCE["analysis_refresh_per_run"], 100)


class AnalysisTrialTests(unittest.TestCase):
    """13차 생각 설정 시험(analysis_trial) — 표본 · 단계마다 같은 근거 · 저장하지 않기 · 하루 한도 · 시간 예산."""

    def setUp(self):
        self.db = _store()
        for i in range(4):
            _put(self.db, f"CVE-K{i}", "T0", kev=True, analysis={"scenario": "x", "rule": 8})
            _put(self.db, f"CVE-A{i}", "T0", analysis={"scenario": "x"})
            _put(self.db, f"CVE-B{i}", "T1", analysis={"scenario": "x"})
        _put(self.db, "CVE-NOAN", "T0")
        _put(self.db, "CVE-OLD", "T1", analysis={"scenario": "x"}, saved_days_ago=400)
        _put(self.db, "CVE-T2", "T2", analysis={"scenario": "x"})
        self.made, self.calls, self.cut = [], [], []
        test = self

        class FakeAnalyzer:
            def __init__(self, thinking_level=None, max_output_tokens=None, models=None):
                self.level, self.max_output_tokens, self.models, self.last_meta = thinking_level, max_output_tokens, list(models), {}
                test.made.append(self)

            def analyze_cve(self, cve, facts):
                test.calls.append((cve["id"], self.level, facts))
                cut = self.level == "high" and cve["id"].startswith("CVE-K") and not test.cut
                if cut:
                    test.cut.append(cve["id"])
                self.last_meta = {"model": self.models[0][0], "seconds": 2.0, "prompt": 1000, "output": 0 if cut else 500,
                                  "thoughts": {"minimal": None, "low": 200, "medium": 800, "high": 3000}[self.level],
                                  "total": 1500, "finish": "MAX_TOKENS" if cut else "STOP", "parsed": not cut}
                if cut:
                    return {}
                return {"root_cause": "원인", "impact": "영향", "mitigation": ["업데이트", "Widget 9.9.9 로"],
                        "attack_steps": [step("Initial Access", "T1190", "요청")], "exploitation": "악용 중"}

        patches = [mock.patch.object(analysis_trial, "Analyzer", FakeAnalyzer),
                   mock.patch.object(analysis_trial, "analysis_inputs", side_effect=lambda st: (f"FACTS {st['id']}", {}, True)),
                   mock.patch.object(analysis_trial.pstate, "read_rpd_state", return_value={}),
                   mock.patch.object(analysis_trial.rate_limit_manager, "daily_headroom", return_value=500)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        merge = mock.patch.object(analysis_trial.pstate, "merge_rpd_state")
        self.merge = merge.start()
        self.addCleanup(merge.stop)

    def test_candidates_are_visible_alerting_rows_with_an_analysis(self):
        self.assertEqual({cid for cid, _t, _k in self.db.analysis_trial_ids()}, {f"CVE-{g}{i}" for g in "KAB" for i in range(4)},
                         "분석 없는 행 · 사이트 창 밖 · 알림 등급이 아닌 행은 뺀다")

    def test_samples_are_fixed_by_the_seed_and_interleaved(self):
        cands = ([(f"CVE-K{i:02}", "T0", True) for i in range(15)] + [(f"CVE-A{i:02}", "T0", False) for i in range(15)]
                 + [(f"CVE-B{i}", "T1", False) for i in range(3)])
        picked = analysis_trial.pick_samples(cands, 10, "s")
        self.assertEqual(picked, analysis_trial.pick_samples(list(reversed(cands)), 10, "s"), "후보 순서와 상관없이 같은 표본")
        self.assertEqual(Counter(g for _c, g in picked), {"KEV": 10, "T0": 10, "T1": 3})
        self.assertEqual([g for _c, g in picked][:7], ["KEV", "T0", "T1", "KEV", "T0", "T1", "KEV"], "무리를 번갈아")
        self.assertTrue(all(c.startswith("CVE-K") for c, g in picked if g == "KEV"))
        self.assertNotEqual(picked, analysis_trial.pick_samples(cands, 10, "다른 시드"))

    def test_every_level_once_per_sample_and_nothing_saved(self):
        with mock.patch.object(self.db, "patch_states") as patch_states, mock.patch.object(self.db, "upsert_cve") as upsert:
            result = analysis_trial.run(self.db, per_group=2)
        self.assertEqual((result["status"], result["calls"], result["planned_calls"], result["saved"]), ("done", 24, 24, False))
        self.assertEqual([a.level for a in self.made], list(analysis_trial.LEVELS))
        self.assertTrue(all(a.models == [main.config.ANALYSIS_MODELS[0]] and a.max_output_tokens == analysis_trial.MAX_OUTPUT_TOKENS
                            for a in self.made), "1차 모델만 · 모든 단계에 같은 출력 한도")
        self.assertEqual(set(Counter((cid, lv) for cid, lv, _f in self.calls).values()), {1}, "표본마다 단계 하나씩 한 번")
        self.assertTrue(all(f == f"FACTS {cid}" for cid, _lv, f in self.calls), "단계마다 같은 근거")
        patch_states.assert_not_called()
        upsert.assert_not_called()
        self.merge.assert_called_once()
        s = result["summary"]
        self.assertEqual((s["minimal"]["usable"], s["high"]["usable"], s["high"]["max_tokens"], s["high"]["parse_failed"]), (6, 5, 1, 1))
        self.assertEqual((s["minimal"]["thoughts_median"], s["low"]["thoughts_median"]), (None, 200.0), "생각 토큰이 없으면 비운다")
        self.assertEqual(s["minimal"]["fixes"]["대응 방안 지움(없는 버전)"], 6, "운영과 같은 검증을 거친다")
        self.assertEqual(s["high"]["by_group"], {"KEV": 1, "T0": 2, "T1": 2})
        kev = next(r for r in result["results"] if r["group"] == "KEV" and r["usable"])
        self.assertEqual(kev["analysis"]["exploitation"], "악용 중.")
        self.assertEqual([x["stored_rule"] for x in result["samples"] if x["group"] == "KEV"], [8, 8])
        self.assertEqual((result["model"], result["samples_from"], result["other_runs"]),
                         (main.config.ANALYSIS_MODELS[0][0], f"시드 {analysis_trial.SEED}", {}), "모델을 안 고르면 1차 모델")
        self.assertEqual(result["quota_before"], {"model_left": 500, "total_left": 1000, "reserve": 300})

    def test_not_enough_quota_skips_before_any_call(self):
        with mock.patch.object(analysis_trial.rate_limit_manager, "daily_headroom", return_value=155):
            result = analysis_trial.run(self.db, per_group=2)
        self.assertEqual(result["status"], "skipped", "두 모델 합 310 - 24 < 새 알림 몫 300")
        self.assertIn("새 알림 몫 300회", result["reason"])
        self.assertEqual((self.made, self.calls), ([], []))
        self.merge.assert_not_called()

    def test_a_chosen_model_alone_with_its_own_quota(self):
        m31 = "gemini-3.1-flash-lite"
        left = {"gemini_35": 20, "gemini_31": 500}
        with mock.patch.object(analysis_trial.rate_limit_manager, "daily_headroom", side_effect=lambda key: left[key]):
            skipped = analysis_trial.run(self.db, per_group=2, model="gemini-3.5-flash-lite")
            self.assertEqual((skipped["status"], self.made), ("skipped", []), "3.5 남은 20회 < 이번 24회")
            self.assertIn("gemini-3.5-flash-lite 남은 20회", skipped["reason"])
            result = analysis_trial.run(self.db, per_group=2, model=m31)
        self.assertEqual((result["status"], result["calls"], result["model"]), ("done", 24, m31))
        self.assertTrue(all(a.models == [(m31, "gemini_31")] for a in self.made), "고른 모델 하나만 — 다음 모델로 넘기지 않는다")
        self.assertEqual(result["quota_before"], {"model_left": 500, "total_left": 520, "reserve": 300})
        unknown = analysis_trial.run(self.db, per_group=2, model="gemini-9")
        self.assertEqual(unknown["status"], "skipped")
        self.assertIn("분석 모델이 아니다 — 쓸 수 있는 값: gemini-3.5-flash-lite, gemini-3.1-flash-lite", unknown["reason"])
        self.assertEqual(len(self.made), len(analysis_trial.LEVELS), "모르는 모델은 부르지 않는다")

    def test_reuses_the_last_real_runs_samples_and_keeps_earlier_runs(self):
        m35, m31 = "gemini-3.5-flash-lite", "gemini-3.1-flash-lite"
        before = {"schema": 1, "model": m35, "status": "done", "generated_at": "2026-12-13T11:13:35+00:00",
                  "seed": analysis_trial.SEED, "per_group": 2, "summary": {"medium": {"calls": 2}},
                  "samples": [{"id": "CVE-B1", "group": "T1"}, {"id": "CVE-K3", "group": "KEV"}, {"id": "CVE-X", "group": "T9"}]}
        result = analysis_trial.run(self.db, per_group=2, model=m31, previous=before)
        self.assertEqual(result["samples_from"], f"지난 시험({m35} 2026-12-13T11:13:35+00:00)")
        self.assertEqual([cid for cid, _lv, _f in self.calls][::len(analysis_trial.LEVELS)], ["CVE-B1", "CVE-K3"],
                         "지난 시험과 같은 CVE · 같은 순서(모르는 무리는 뺀다)")
        self.assertEqual(([s["id"] for s in result["samples"]], result["planned_calls"]), (["CVE-B1", "CVE-K3"], 8))
        self.assertEqual((result["status"], result["other_runs"]), ("done", {m35: before}))
        self.assertTrue(json.dumps(result, ensure_ascii=False))
        # 사이트 파일 — 맨 위가 3.1 dry-run(가장 늦음), other_runs 에 3.5 · 3.1 의 실제 시험
        real31 = dict(before, model=m31, generated_at="2026-12-13T20:00:00+00:00", samples=[{"id": "CVE-K1", "group": "KEV"}])
        site = {"model": m31, "status": "dry-run", "generated_at": "2026-12-14T00:00:00+00:00", "seed": analysis_trial.SEED,
                "per_group": 2, "samples": [{"id": "CVE-A0", "group": "T0"}], "other_runs": {m35: before, m31: real31}}
        dry = analysis_trial.run(self.db, dry_run=True, per_group=2, model=m31, previous=site)
        self.assertEqual(dry["samples_from"], f"지난 시험({m31} 2026-12-13T20:00:00+00:00)", "dry-run 결과는 표본으로 쓰지 않는다")
        self.assertEqual([s["id"] for s in dry["samples"]], ["CVE-K1"])
        self.assertEqual(dry["other_runs"], {m35: before, m31: real31}, "dry-run 은 같은 모델의 지난 실제 시험을 지우지 않는다")
        again = analysis_trial.run(self.db, per_group=2, model=m31, previous=site)
        self.assertEqual((again["status"], again["other_runs"]), ("done", {m35: before}),
                         "실제로 다시 돌리면 같은 모델의 지난 것은 이번 것으로 바뀐다")
        nested = dict(site, other_runs={m35: dict(before, other_runs={"x": before})})
        kept = analysis_trial.run(self.db, dry_run=True, per_group=2, model=m31, previous=nested)["other_runs"]
        self.assertNotIn("other_runs", kept[m35], "지난 결과는 한 겹만")
        newer = dict(before, generated_at="2026-12-15T00:00:00+00:00")
        kept = analysis_trial.run(self.db, dry_run=True, per_group=2, model=m31,
                                  previous=dict(site, other_runs={m35: before, "b": newer}))["other_runs"]
        self.assertEqual(kept[m35]["generated_at"], "2026-12-15T00:00:00+00:00", "모델마다 가장 늦은 것 하나")
        for changed in (dict(before, seed="다른 시드"), dict(before, per_group=3)):
            fresh = analysis_trial.run(self.db, dry_run=True, per_group=2, model=m31, previous=changed)
            self.assertEqual(fresh["samples_from"], f"시드 {analysis_trial.SEED}", "시드 · 무리당 건수가 다르면 새로 뽑는다")
            self.assertEqual(len(fresh["samples"]), 6)

    def test_main_reads_the_site_file_and_passes_the_chosen_model(self):
        seen = {}

        def fake_run(db, **kw):
            seen.update(kw)
            return {"status": "dry-run", "reason": "", "summary": {}, "other_runs": {}}
        import store
        with mock.patch.object(analysis_trial, "published", return_value={"x": 1}), \
                mock.patch.object(analysis_trial, "run", side_effect=fake_run), \
                mock.patch.object(analysis_trial, "write", return_value="p"), \
                mock.patch.object(store, "create_store", return_value=self.db), \
                mock.patch.object(analysis_trial, "MODEL", "gemini-3.1-flash-lite"):
            self.assertEqual(analysis_trial.main(["--dry-run"]), 0)
        self.assertEqual(seen, {"dry_run": True, "model": "gemini-3.1-flash-lite", "previous": {"x": 1}})

    def test_workflow_offers_the_analysis_models(self):
        """maintenance.yml 의 trial_model 선택지 = 분석 모델 이름, 시험 단계가 그 값을 ANALYSIS_TRIAL_MODEL 로 넘긴다."""
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".github", "workflows", "maintenance.yml")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        block = re.search(r"\n      trial_model:\n((?:        .*\n)+)", text).group(1)
        self.assertEqual(sorted(re.findall(r"^          - (\S+)$", block, re.M)),
                         sorted(m for m, _k in main.config.ANALYSIS_MODELS))
        self.assertIn("ANALYSIS_TRIAL_MODEL: ${{ inputs.trial_model }}", text)

    def test_published_file_or_none(self):
        body = json.dumps({"model": "gemini-3.5-flash-lite", "status": "done"}).encode()
        nowhere = os.path.join(tempfile.mkdtemp(), "none.json")
        with mock.patch.object(analysis_trial.pages, "fetch_published", return_value=body):
            self.assertEqual(analysis_trial.published()["status"], "done")
        with mock.patch.object(analysis_trial.pages, "fetch_published", return_value=b"[1]"), \
                mock.patch.object(analysis_trial, "REPO_COPY", nowhere):
            self.assertIsNone(analysis_trial.published())
        with mock.patch.object(analysis_trial.pages, "fetch_published", side_effect=OSError("404")), \
                mock.patch.object(analysis_trial, "REPO_COPY", nowhere), \
                self.assertLogs("Argus", level="WARNING") as logs:
            self.assertIsNone(analysis_trial.published())
        self.assertIn("지난 시험 결과를 읽지 못했다", "\n".join(logs.output))
        self.assertIn("저장소 사본도 쓸 수 없다", "\n".join(logs.output))

    def test_published_falls_back_to_the_repo_copy_only_when_the_site_has_none(self):
        """사이트에서 받지 못하거나(404 · 빈 파일 · dict 아님) 읽지 못하면 저장소 사본, 사이트에 있으면 사이트 것(18차)."""
        site = json.dumps({"model": "gemini-3.5-flash-lite", "status": "done", "generated_at": "site"}).encode()
        tmp = tempfile.mkdtemp()
        copy_path = os.path.join(tmp, "analysis-trials.json")
        with open(copy_path, "w", encoding="utf-8") as f:
            json.dump({"model": "gemini-3.1-flash-lite", "status": "done", "generated_at": "repo"}, f)
        with mock.patch.object(analysis_trial, "REPO_COPY", copy_path):
            with mock.patch.object(analysis_trial.pages, "fetch_published", return_value=site):
                self.assertEqual(analysis_trial.published()["generated_at"], "site")
            for effect in (dict(side_effect=OSError("HTTP Error 404")), dict(return_value=b""),
                           dict(return_value=b"[1]"), dict(return_value=None)):
                with self.subTest(effect=effect), \
                        mock.patch.object(analysis_trial.pages, "fetch_published", **effect), \
                        self.assertLogs("Argus", level="INFO") as logs:
                    self.assertEqual(analysis_trial.published()["generated_at"], "repo")
                self.assertIn("저장소 사본(data/analysis-trials.json, repo)을 쓴다", "\n".join(logs.output))
        with open(copy_path, "w", encoding="utf-8") as f:
            f.write("[1]")
        with mock.patch.object(analysis_trial, "REPO_COPY", copy_path), \
                mock.patch.object(analysis_trial.pages, "fetch_published", return_value=None):
            self.assertIsNone(analysis_trial.published())

    def test_repo_copy_is_the_last_real_trials(self):
        """저장소 사본(data/analysis-trials.json)은 사이트에서 빠지기 전 마지막 결과 — 12-13 의 3.1 시험이 맨 위, 3.5 시험이 other_runs."""
        self.assertEqual(analysis_trial.REPO_COPY, os.path.join(ROOT, "data", "analysis-trials.json"))
        with open(analysis_trial.REPO_COPY, encoding="utf-8") as f:
            copy = json.load(f)
        self.assertEqual((copy["schema"], copy["model"], copy["status"]), (analysis_trial.SCHEMA, "gemini-3.1-flash-lite", "done"))
        self.assertEqual(sorted(copy["other_runs"]), ["gemini-3.5-flash-lite"])
        self.assertEqual(copy["other_runs"]["gemini-3.5-flash-lite"]["status"], "done")
        self.assertEqual((copy["seed"], copy["per_group"], len(copy["samples"])), ("argus-13", 10, 30))
        runs = analysis_trial.real_runs(copy)
        self.assertEqual(sorted(r["model"] for r in runs), ["gemini-3.1-flash-lite", "gemini-3.5-flash-lite"])
        picked, source = analysis_trial.reused_samples(runs, 10)
        self.assertEqual(len(picked), 30)
        self.assertEqual(source, f"gemini-3.1-flash-lite {copy['generated_at']}")

    def test_stops_at_the_reserve_or_the_time_budget(self):
        plenty = {"model_left": 500, "total_left": 1000, "reserve": 300}
        low = dict(plenty, total_left=300)
        with mock.patch.object(analysis_trial, "quota", side_effect=[plenty, plenty, low, low]):
            result = analysis_trial.run(self.db, per_group=2)
        self.assertEqual((result["status"], result["calls"]), ("partial", 1))
        self.assertIn("새 알림 몫", result["reason"])
        self.merge.assert_called_once()
        ticks = iter(range(0, 10000, 60))
        result = analysis_trial.run(self.db, per_group=2, budget_s=150, clock=lambda: next(ticks))
        self.assertEqual((result["status"], result["calls"]), ("partial", 2))
        self.assertIn("시간 예산(150초)", result["reason"])

    def test_dry_run_calls_no_model_and_the_result_file(self):
        result = analysis_trial.run(self.db, dry_run=True, per_group=1)
        self.assertEqual((result["status"], result["calls"], self.made), ("dry-run", 0, []))
        self.assertEqual([s["group"] for s in result["samples"]], ["KEV", "T0", "T1"])
        self.assertTrue(all(s["facts"] == f"FACTS {s['id']}" for s in result["samples"]))
        self.merge.assert_not_called()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(analysis_trial.pages, "DATA_DIR", tmp):
            path = analysis_trial.write(result)
            self.assertEqual(os.path.basename(path), "analysis-trials.json")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["status"], "dry-run")


if __name__ == "__main__":
    unittest.main()
