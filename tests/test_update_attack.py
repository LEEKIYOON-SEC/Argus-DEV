import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import update_attack as ua  # noqa: E402


def _tactic(ref, short, name, tid):
    return {"type": "x-mitre-tactic", "id": ref, "x_mitre_shortname": short, "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}


def _pattern(ref, tid, name, phases, **extra):
    refs = [{"source_name": "capec", "external_id": "CAPEC-1"},
            {"source_name": "mitre-attack", "external_id": tid}]
    obj = {"type": "attack-pattern", "id": ref, "name": name, "external_references": refs,
           "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases]}
    obj.update(extra)
    return obj


def _revoked_by(src, dst):
    return {"type": "relationship", "id": f"relationship--{src}", "relationship_type": "revoked-by",
            "source_ref": src, "target_ref": dst}


# MITRE 가 내려 주는 STIX 묶음 모양 그대로 줄인 것 — 판 · 매트릭스 전술 순서 · 기법 · 대체 관계.
TACTICS = [
    _tactic("x-mitre-tactic--ia", "initial-access", "Initial Access", "TA0001"),
    _tactic("x-mitre-tactic--ex", "execution", "Execution", "TA0002"),
    _tactic("x-mitre-tactic--pe", "persistence", "Persistence", "TA0003"),
    _tactic("x-mitre-tactic--pr", "privilege-escalation", "Privilege Escalation", "TA0004"),
    _tactic("x-mitre-tactic--st", "stealth", "Stealth", "TA0005"),
    _tactic("x-mitre-tactic--im", "impact", "Impact", "TA0040"),
]
OBJECTS = [
    {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "name": "Enterprise ATT&CK",
     "x_mitre_version": "20.1", "modified": "2026-11-05T15:11:27.678Z"},
    {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1",
     "tactic_refs": [t["id"] for t in TACTICS]},
    {"type": "marking-definition", "id": "marking-definition--1",
     "definition": {"statement": "Copyright 2015-2026, The MITRE Corporation."}},
    *TACTICS,
    _pattern("attack-pattern--t1190", "T1190", "Exploit Public-Facing Application", ["initial-access"]),
    _pattern("attack-pattern--t1059", "T1059", "Command and Scripting Interpreter", ["execution"]),
    _pattern("attack-pattern--t1059-001", "T1059.001", "PowerShell", ["execution"], x_mitre_is_subtechnique=True),
    # 전술 순서는 매트릭스 순서로 맞춘다 — 묶음 안의 순서와 다르게 넣어 둔다.
    _pattern("attack-pattern--t1078", "T1078", " Valid Accounts ",
             ["stealth", "persistence", "privilege-escalation", "initial-access"]),
    _pattern("attack-pattern--t1486", "T1486", "Data Encrypted for Impact", ["impact"]),
    # 다른 킬체인(모바일)의 단계는 옮기지 않는다.
    {**_pattern("attack-pattern--t1404", "T1404", "Exploitation for Privilege Escalation", ["privilege-escalation"]),
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "privilege-escalation"},
                           {"kill_chain_name": "mitre-mobile-attack", "phase_name": "privilege-escalation"}]},
    # 대체된 번호 — 바로 대체 · 두 번 대체 · 폐기된 번호로 대체 · 대체 관계 없이 대체 표시만.
    _pattern("attack-pattern--t1086", "T1086", "PowerShell", ["execution"], revoked=True),
    _pattern("attack-pattern--t1500", "T1500", "Compile After Delivery", ["stealth"], revoked=True),
    _pattern("attack-pattern--t1600", "T1600", "Middle", ["stealth"], revoked=True),
    _pattern("attack-pattern--t1043", "T1043", "Commonly Used Port", ["impact"], x_mitre_deprecated=True),
    _pattern("attack-pattern--t1099", "T1099", "Timestomp", ["stealth"], revoked=True),
    _pattern("attack-pattern--t1002", "T1002", "Gone", ["impact"], revoked=True),
    _revoked_by("attack-pattern--t1086", "attack-pattern--t1059-001"),
    _revoked_by("attack-pattern--t1500", "attack-pattern--t1600"),
    _revoked_by("attack-pattern--t1600", "attack-pattern--t1059"),
    _revoked_by("attack-pattern--t1099", "attack-pattern--t1043"),
    {"type": "relationship", "id": "relationship--uses", "relationship_type": "uses",
     "source_ref": "intrusion-set--1", "target_ref": "attack-pattern--t1190"},
]


def bundle(objects=None):
    return json.dumps({"type": "bundle", "id": "bundle--1",
                       "objects": OBJECTS if objects is None else objects}).encode("utf-8")


class ParseTests(unittest.TestCase):
    def test_reads_version_tactics_and_live_techniques(self):
        t = ua.parse_bundle(bundle())
        self.assertEqual((t["version"], t["modified"]), ("20.1", "2026-11-05"))
        self.assertEqual(list(t["tactics"]), ["initial-access", "execution", "persistence",
                                              "privilege-escalation", "stealth", "impact"])
        self.assertEqual(t["tactics"]["stealth"], "Stealth")
        self.assertEqual(t["techniques"]["T1190"], {"name": "Exploit Public-Facing Application",
                                                    "tactics": ["initial-access"]})
        self.assertEqual(t["techniques"]["T1059.001"]["name"], "PowerShell")
        self.assertEqual(t["techniques"]["T1078"], {"name": "Valid Accounts", "tactics": [
            "initial-access", "persistence", "privilege-escalation", "stealth"]}, "이름 공백 정리 · 매트릭스 순서")
        self.assertEqual(t["techniques"]["T1404"]["tactics"], ["privilege-escalation"], "다른 킬체인은 빼고")
        self.assertEqual(sorted(t["techniques"]), ["T1059", "T1059.001", "T1078", "T1190", "T1404", "T1486"])

    def test_revoked_ids_point_to_the_live_replacement(self):
        t = ua.parse_bundle(bundle())
        self.assertEqual(t["replaced"], {"T1086": "T1059.001", "T1500": "T1059", "T1600": "T1059"})
        # 폐기(대체 없음) · 폐기된 번호로 대체 · 대체 관계 없는 대체 표시는 번호만 따로
        self.assertEqual(t["retired"], ["T1002", "T1043", "T1099"])

    def test_unknown_tactic_on_live_technique_is_refused(self):
        objs = OBJECTS + [_pattern("attack-pattern--x", "T1999", "X", ["no-such-tactic"])]
        with self.assertRaises(ua.AttackError):
            ua.parse_bundle(bundle(objs))

    def test_live_technique_without_tactic_is_refused(self):
        objs = OBJECTS + [_pattern("attack-pattern--x", "T1999", "X", [])]
        with self.assertRaises(ua.AttackError):
            ua.parse_bundle(bundle(objs))

    def test_missing_version_or_not_a_bundle_is_refused(self):
        objs = [o for o in OBJECTS if o["type"] != "x-mitre-collection"]
        with self.assertRaises(ua.AttackError):
            ua.parse_bundle(bundle(objs))
        with self.assertRaises(ua.AttackError):
            ua.parse_bundle(b'{"type": "bundle"}')
        with self.assertRaises(ua.AttackError):
            ua.parse_bundle(b'{"objects": [')


class ValidateTests(unittest.TestCase):
    def test_too_few_techniques_or_tactics_is_refused(self):
        t = ua.parse_bundle(bundle())   # 기법 6 · 전술 6
        with mock.patch.object(ua, "MIN_TECHNIQUES", 6), mock.patch.object(ua, "MIN_TACTICS", 6):
            ua.validate(t)
        with mock.patch.object(ua, "MIN_TECHNIQUES", 7), mock.patch.object(ua, "MIN_TACTICS", 6):
            with self.assertRaises(ua.AttackError):
                ua.validate(t)
        with mock.patch.object(ua, "MIN_TECHNIQUES", 6), mock.patch.object(ua, "MIN_TACTICS", 7):
            with self.assertRaises(ua.AttackError):
                ua.validate(t)


class RenderTests(unittest.TestCase):
    def test_sorted_by_number_one_technique_per_line(self):
        text = ua.render(ua.parse_bundle(bundle()), 2026)
        data = json.loads(text)
        self.assertEqual(list(data["techniques"]), ["T1059", "T1059.001", "T1078", "T1190", "T1404", "T1486"])
        self.assertEqual(list(data["replaced"]), ["T1086", "T1500", "T1600"])
        self.assertIn('  "T1190": {"name": "Exploit Public-Facing Application", "tactics": ["initial-access"]},\n', text)
        self.assertEqual((data["version"], data["modified"]), ("20.1", "2026-11-05"))

    def test_copyright_and_license_travel_with_the_copy(self):
        """ATT&CK 이용 약관: 사본마다 MITRE 저작권 표기와 약관 문구를 함께 싣는다."""
        data = json.loads(ua.render(ua.parse_bundle(bundle()), 2026))
        self.assertEqual(data["_copyright"], "© 2026 The MITRE Corporation. This work is reproduced and "
                                             "distributed with the permission of The MITRE Corporation.")
        self.assertIn("license to use ATT&CK® for research, development, and commercial purposes", data["_license"])
        self.assertIn("reproduce MITRE's copyright designation and this license in any such copy", data["_license"])
        self.assertEqual(data["_trademark"], "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.")
        self.assertEqual(data["_terms"], "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/")
        self.assertIn("MITRE ATT&CK Enterprise 20.1", data["_source"])

    def test_same_input_renders_same_text(self):
        reordered = list(reversed(OBJECTS))
        self.assertEqual(ua.render(ua.parse_bundle(bundle()), 2026), ua.render(ua.parse_bundle(bundle(reordered)), 2026))


class MainTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(ua, "MIN_TECHNIQUES", 3), mock.patch.object(ua, "MIN_TACTICS", 3), \
                mock.patch.object(ua, "_download", side_effect=AssertionError("네트워크를 쓰면 안 된다")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ua.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_writes_then_leaves_unchanged_file_alone(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "enterprise-attack.json"), os.path.join(d, "attack.json")
            with open(src, "wb") as f:
                f.write(bundle())
            code, out, _ = self.run_main("--source", src, "--out", dst)
            self.assertEqual(code, 0)
            self.assertIn("ATT&CK Enterprise 20.1 (2026-11-05) · 전술 6개 · 기법 6개(하위 기법 1) · 대체 3 · 폐기 3", out)
            with open(dst, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["version"], "20.1")
            code, out, _ = self.run_main("--source", src, "--out", dst)
            self.assertEqual(code, 0)
            self.assertIn("바뀐 것 없음", out)

    def test_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "enterprise-attack.json"), os.path.join(d, "attack.json")
            with open(src, "wb") as f:
                f.write(bundle())
            code, _, _ = self.run_main("--source", src, "--out", dst, "--dry-run")
            self.assertEqual(code, 0)
            self.assertFalse(os.path.exists(dst))

    def test_broken_source_keeps_existing_file(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = os.path.join(d, "enterprise-attack.json"), os.path.join(d, "attack.json")
            with open(src, "wb") as f:
                f.write(bundle()[:300])  # 잘린 JSON
            with open(dst, "w", encoding="utf-8") as f:
                f.write("기존")
            code, _, err = self.run_main("--source", src, "--out", dst)
            self.assertEqual(code, 1)
            self.assertIn("ATT&CK 표를 만들지 못함", err)
            with open(dst, encoding="utf-8") as f:
                self.assertEqual(f.read(), "기존")


class CommittedDataTests(unittest.TestCase):
    """저장소에 넣은 data/attack_techniques.json — AI 분석 검증이 읽는 그 파일."""

    @classmethod
    def setUpClass(cls):
        with open(ua.OUT_PATH, encoding="utf-8") as f:
            cls.text = f.read()
        cls.data = json.loads(cls.text)

    def test_carries_copyright_and_license(self):
        self.assertRegex(self.data["_copyright"], r"^© \d{4} The MITRE Corporation\. This work is reproduced and "
                                                  r"distributed with the permission of The MITRE Corporation\.$")
        self.assertEqual(self.data["_license"], ua.LICENSE_TEXT)
        self.assertEqual(self.data["_trademark"], ua.TRADEMARK_TEXT)
        self.assertEqual(self.data["_terms"], ua.TERMS_URL)

    def test_is_a_whole_and_consistent_table(self):
        techs, tactics = self.data["techniques"], self.data["tactics"]
        self.assertGreaterEqual(len(techs), ua.MIN_TECHNIQUES)
        self.assertGreaterEqual(len(tactics), ua.MIN_TACTICS)
        self.assertEqual(list(techs), sorted(techs, key=ua._id_key))
        for tid, t in techs.items():
            self.assertRegex(tid, r"^T\d{4}(\.\d{3})?$")
            self.assertTrue(t["name"] and t["tactics"], tid)
            self.assertLessEqual(set(t["tactics"]), set(tactics), tid)
            if "." in tid:
                self.assertIn(tid.split(".")[0], techs, f"{tid}: 상위 기법")
        for old, new in self.data["replaced"].items():
            self.assertNotIn(old, techs)
            self.assertIn(new, techs, f"{old} → {new}")
        self.assertFalse(set(self.data["retired"]) & (set(techs) | set(self.data["replaced"])))
        self.assertEqual(self.text, ua.render(self.data, int(self.data["_copyright"][2:6])),
                         "생성기가 쓰는 모양 그대로(손으로 고치지 않았다)")


if __name__ == "__main__":
    unittest.main()
