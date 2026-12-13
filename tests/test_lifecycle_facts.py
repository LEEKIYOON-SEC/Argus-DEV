"""AI 분석 지시문의 제품 수명주기 근거(13차) — src/lifecycle_facts.py

판정은 화면과 같은 docs/js/lifecycle.js 가 한다(Node 로 src/eol_facts.js 를 부른다 — tests/eol_facts.test.js).
여기서는 근거 줄의 꼴, 검증(analysis_check)이 그 줄을 읽는 꼴, Node 가 없거나 실패할 때, 실제 호출을 본다.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import analysis_check as ac  # noqa: E402
import lifecycle_facts as lf  # noqa: E402

NODE = "/usr/bin/node"


class FormatTests(unittest.TestCase):
    def test_lines_in_order_with_supported_releases(self):
        entries = [
            {"product": "nginx", "cycle": "1.31", "status": "ACTIVE", "eol_date": None, "supported": []},
            {"product": "Microsoft Windows", "cycle": "10-22h2", "status": "EXTENDED_SUPPORT", "eol_date": "2025-10-14",
             "extended_support_end": "2028-10-10", "supported": ["11-24h2-e"]},
            {"product": "Microsoft Windows Server", "cycle": "2019", "status": "SECURITY_SUPPORT", "eol_date": "2029-01-09"},
            {"product": "nginx", "cycle": "1.25", "status": "EOL", "eol_date": "2024-05-29", "supported": ["1.31", "1.30"]},
            {"product": "Acme", "cycle": "1", "status": "UNKNOWN"},
            {"product": "Django", "cycle": "5.2", "status": "ACTIVE", "eol_date": "2028-04-30"},
        ]
        self.assertEqual(lf.format_lines(entries), [
            "- nginx 1.25: 지원 종료(EOL 2024-05-29) — 보안 업데이트 없음 · 아직 지원되는 판: 1.31, 1.30",
            "- Microsoft Windows 10-22h2: 일반 지원 종료(EOL 2025-10-14) · 유료 연장 지원 중(2028-10-10까지) · 아직 지원되는 판: 11-24h2-e",
            "- Microsoft Windows Server 2019: 보안 업데이트만 지원(2029-01-09까지)",
            "- nginx 1.31: 지원 중",
            "- Django 5.2: 지원 중(예정 종료일 2028-04-30)",
        ], "지원이 끝난 판부터 — 판정을 모르는(UNKNOWN) 판은 적지 않는다")

    def test_missing_dates_duplicates_and_cap(self):
        self.assertEqual(lf.format_lines([{"product": "P", "cycle": "1", "status": "EOL"}]),
                         ["- P 1: 지원 종료(EOL) — 보안 업데이트 없음"], "날짜가 없으면 지어내지 않는다")
        self.assertEqual(lf.format_lines([{"product": "P", "cycle": "1", "status": "EOL", "eol_date": "2020-01-01"}] * 2),
                         ["- P 1: 지원 종료(EOL 2020-01-01) — 보안 업데이트 없음"], "같은 줄은 한 번")
        many = lf.format_lines([{"product": "P", "cycle": str(i), "status": "ACTIVE"} for i in range(9)])
        self.assertEqual((len(many), many[-1]), (7, "- (+3 more)"), "여섯 줄까지")
        self.assertEqual(lf.format_lines([{"product": "", "cycle": "", "status": "EOL"}, "x", None]), [])
        self.assertEqual(lf.format_lines([{"product": "P", "cycle": "1", "status": "ACTIVE", "supported": ["2"]}]),
                         ["- P 1: 지원 중"], "지원 중인 판에는 다른 판을 적지 않는다")

    def test_the_check_reads_the_lines_it_writes(self):
        eol = "\n".join(lf.format_lines([{"product": "P", "cycle": "1", "status": "EOL", "eol_date": "2020-01-01"}]))
        ext = "\n".join(lf.format_lines([{"product": "P", "cycle": "1", "status": "EXTENDED_SUPPORT", "eol_date": "2020-01-01"}]))
        self.assertTrue(ac.lifecycle_eol(eol), "지원 종료 줄 → 지원되는 판으로 옮기는 항목을 채운다")
        self.assertFalse(ac.lifecycle_eol(ext), "유료 연장 지원 중은 지원 종료가 아니다(사이트 EOL 표시와 같다)")
        self.assertTrue(ac.eol_supported(ext), "다만 일반 지원 종료를 말해도 되는 근거다")


class CallTests(unittest.TestCase):
    def setUp(self):
        lf._disabled = False
        self.addCleanup(setattr, lf, "_disabled", False)

    def test_payload_sent_to_the_helper(self):
        done = subprocess.CompletedProcess([], 0, stdout=json.dumps(
            {"entries": [{"product": "P", "cycle": "1", "status": "EOL"}], "unresolved": 0}), stderr="")
        fixes = {"apache2": {"Debian:12": ["2.4.62-1"]}}
        with mock.patch.object(lf.shutil, "which", return_value=NODE), \
                mock.patch.object(lf.subprocess, "run", return_value=done) as run, \
                mock.patch.object(lf, "_today", return_value="2026-12-12"):
            out = lf.lines_for({"affected": [{"vendor": "Apache", "product": "HTTP Server", "versions": "1.3.9", "source": "nvd"},
                                             {"vendor": "N/A", "product": "Widget"}, "깨진 항목"]}, fixes)
        self.assertEqual(out, ["- P 1: 지원 종료(EOL) — 보안 업데이트 없음"])
        args, kwargs = run.call_args
        self.assertEqual(args[0], [NODE, lf.HELPER, lf.LIFECYCLE, lf.ALIASES])
        self.assertEqual(json.loads(kwargs["input"]), {
            "today": "2026-12-12", "packages": fixes,
            "affected": [{"vendor": "Apache", "product": "HTTP Server", "versions": "1.3.9"},
                         {"vendor": "", "product": "Widget", "versions": ""}]})
        self.assertEqual(kwargs["timeout"], lf._TIMEOUT)

    def test_without_node_it_gives_up_once_for_the_run(self):
        with mock.patch.object(lf.shutil, "which", return_value=None) as which, \
                mock.patch.object(lf.logger, "warning") as warn:
            self.assertIsNone(lf.lines_for({"affected": []}))
            self.assertIsNone(lf.lines_for({"affected": []}))
        self.assertEqual((which.call_count, warn.call_count), (1, 1), "경고는 한 번 — 그 뒤로는 부르지 않는다")
        self.assertIn("node 없음", warn.call_args[0][0])

    def test_a_failing_helper_gives_up_for_the_run(self):
        for failure in (subprocess.CompletedProcess([], 1, stdout="", stderr="Error: boom"),
                        subprocess.TimeoutExpired(cmd="node", timeout=lf._TIMEOUT),
                        subprocess.CompletedProcess([], 0, stdout="깨진 답", stderr="")):
            lf._disabled = False
            kind = {"side_effect": failure} if isinstance(failure, Exception) else {"return_value": failure}
            with self.subTest(failure=type(failure).__name__), mock.patch.object(lf.shutil, "which", return_value=NODE), \
                    mock.patch.object(lf.subprocess, "run", **kind) as run, mock.patch.object(lf.logger, "warning") as warn:
                self.assertIsNone(lf.lines_for({"affected": [{"vendor": "A", "product": "B", "versions": "1"}]}))
                self.assertIsNone(lf.lines_for({"affected": []}))
                self.assertEqual((run.call_count, warn.call_count), (1, 1))
        self.assertIn("수명주기 근거 없이", warn.call_args[0][0])

    @unittest.skipUnless(shutil.which("node"), "node 가 없다")
    def test_real_helper_with_the_committed_data(self):
        out = lf.lines_for({"affected": [{"vendor": "Apache Software Foundation", "product": "Apache HTTP Server",
                                          "versions": "1.3.0 부터 1.3.42 이전"}]})
        self.assertTrue(out and out[0].startswith("- Apache HTTP Server 1.3: 지원 종료(EOL 2010-02-03) — 보안 업데이트 없음"), out)
        self.assertEqual(lf.lines_for({"affected": [{"vendor": "Acme", "product": "Widget", "versions": "1.0"}]}), [],
                         "이어진 판이 없으면 [] — 근거에 '모름' 으로 적는다")


if __name__ == "__main__":
    unittest.main()
