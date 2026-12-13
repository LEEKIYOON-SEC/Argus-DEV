import base64
import binascii
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from typing import Dict, Iterator, List, Optional, Pattern, Set, Tuple

import requests

import enrichment_sources
import pages
import rule_license
import rule_manager
from fields import CVE_RE
from logger import logger

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "docs", "data")
_OUT = os.path.join(_DATA, "detection-rules.json")

_TIMEOUT = 180

# 라이선스 표기는 rule_license 한 곳에서 정한다 — 항목마다 license(· YARA 는 license_url · link_only)를 적는다.
ALL_ENGINES = frozenset(("sigma", "nuclei", "splunk", "yara", "snort2", "snort3", "suricata5", "suricata7")
                        + rule_license.CROWDSEC_ENGINES + rule_license.SIEM_ENGINES)
# 받고 이월하는 묶음 — 엔진마다, 여러 엔진을 싣는 출처(VulnCheck)는 출처 하나로 센다(rule_license.unit_of).
# 엔진으로만 세면 ET Open 은 받고 VulnCheck 만 실패한 날 VulnCheck 의 Snort 룰을 이월하지 못한다.
ALL_UNITS = ALL_ENGINES | frozenset(rule_license.SOURCE_UNITS.values())


# CVE · 엔진 · 출처마다 싣는 룰 수 상한(_cap_group · _limit) — 탐지 룰(Snort · Suricata · Sigma · Splunk · YARA · CrowdSec)에는
# 상한이 없고, nuclei 점검 템플릿만 이만큼 둔다(화면에 하나만 싣는다 — rule_manager._choose).
MAX_PER_ENGINE = 3

# 룰마다 CVE 를 적는 방식이 다르다 — 'CVE-2026-1' 문자열만 찾으면 메시지에 번호가 없는 룰을 통째로 놓친다
# (MEASUREMENTS 2026-10-22: Snort 3 Community 는 1,031건 중 17건만 잡혔다).
_REF_CVE = re.compile(r'reference\s*:\s*cve\s*,\s*(?:CVE-)?(\d{4}-\d{4,})', re.IGNORECASE)  # Snort · Suricata
_TAG_CVE = re.compile(r'\bcve\.(\d{4}-\d{4,})\b', re.IGNORECASE)  # Sigma 태그 cve.2021-44228
_NAME_CVE = re.compile(r'CVE_(\d{4})_(\d{4,})', re.IGNORECASE)  # YARA 룰 이름 EXPL_Log4j_CVE_2021_44228


def version_of(engine: str, text: str) -> str:
    """룰의 판 표시(Sigma modified · Splunk version) — 색인에는 본문을 싣지 않으므로 여기서 읽어 ver 로 적는다.
    화면 스냅샷의 본문에서 같은 함수(rule_manager.version)로 읽은 값과 견줘 새 판인지 본다. 네트워크 룰은 색인에 본문(rev)이 있다."""
    return rule_manager.version({"engine": engine, "code": text})


def cves_in(text: str, *forms: Pattern) -> Set[str]:
    found = {c.upper() for c in CVE_RE.findall(text)}
    for form in forms:
        found.update("CVE-" + "-".join(m.groups()) for m in form.finditer(text))
    return found


def _cap_group(entry: Dict) -> Tuple[str, str]:
    # 상한(MAX_PER_ENGINE)은 엔진 · 출처(rule_license.source_of)마다 따로 센다. 출처끼리 같은 엔진의 자리를 함께 쓰면 먼저 넣는
    # 출처가 자리를 채워 뒤의 출처가 빠진다 — Snort 2.9 칸을 Snort Community 가 채워 ET Open 의 Snort 2.9 룰이 빠졌다(2026-12-11
    # 실측 25개 CVE, CVE-2026-142748 NemesIIS). VulnCheck 도 같은 까닭으로 따로 센다(11차).
    return str(entry.get("engine") or ""), rule_license.source_of(entry) or ""


def _limit(group: Tuple[str, str]) -> Optional[int]:
    # 탐지 룰은 다 싣는다(2026-12-11 사용자 결정 — 네트워크 룰은 11차 보완 2, Sigma · Splunk · YARA · CrowdSec 은 12차).
    # 출처마다 3개로 자르면 네트워크 룰은 CVE 540개에서 빠졌고(CVE-2021-44228 은 ET Open 이 엔진마다 106개), 화면에 엔진마다
    # 하나만 싣던 Sigma · Splunk · YARA 는 CVE 하나에 최대 14 · 17 · 10개다(실측 기록 2026-12-11). VulnCheck 의 묶음(최대 13개)도 같다.
    if group[0] in rule_license.NETWORK_ENGINES or group[0] in rule_license.SINGLE_DETECTION_ENGINES:
        return None
    return MAX_PER_ENGINE


def _add(index: Dict[str, List[Dict]], cve: str, entry: Dict) -> None:
    bucket = index.setdefault(cve.upper(), [])
    group = _cap_group(entry)
    same = [e for e in bucket if _cap_group(e) == group]
    if any(e.get("path") == entry.get("path") for e in same):
        return
    limit = _limit(group)
    if limit is not None and len(same) >= limit:
        return
    bucket.append(entry)


def _github_tarball(owner: str, repo: str, label: str) -> Optional[bytes]:
    token = os.environ.get("GH_TOKEN", "").strip()
    if not token:
        logger.warning(f"  ⚠️ GH_TOKEN 없음 → {label} 생략 "
                       f"(무토큰은 익명 60회/시 한도라 조용히 막힌다)")
        return None
    headers = {"User-Agent": "argus-rule-index", "Authorization": f"token {token}"}
    url = f"https://api.github.com/repos/{owner}/{repo}/tarball"
    try:
        resp = requests.get(url, headers=headers, timeout=_TIMEOUT)
        resp.raise_for_status()
        logger.info(f"  📥 {label} tarball {len(resp.content) / 1e6:.1f}MB")
        return resp.content
    except requests.exceptions.RequestException as e:
        logger.warning(f"  ⚠️ {label} 다운로드 실패 → 이 소스 생략: {e}")
        return None


def collect_sigma(index: Dict[str, List[Dict]]) -> Set[str]:
    data = _github_tarball("SigmaHQ", "sigma", "SigmaHQ")
    if data is None:
        return set()
    n = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                path = member.name.split("/", 1)[1] if "/" in member.name else member.name
                # 룰은 rules · rules-* 폴더에만 있다. regression_data/rules-…/info.yml 은 룰마다 둔 시험 정보(제목에 CVE)라 룰이
                # 아니다 — 이름에 '/rules' 가 든 파일을 다 읽던 때 CVE 3개의 Sigma 칸이 이 파일이었다(2026-12-11).
                if not (member.isfile() and member.name.endswith(".yml")
                        and path.split("/", 1)[0].startswith("rules")):
                    continue
                f = tar.extractfile(member)
                if not f:
                    continue
                text = f.read().decode("utf-8", errors="ignore")
                cves = cves_in(text, _TAG_CVE)
                if not cves:
                    continue
                ver = version_of("sigma", text)
                for cve in cves:
                    _add(index, cve, rule_license.apply({
                        "engine": "sigma", "source": "SigmaHQ", "path": path, "ver": ver,
                        "url": f"https://github.com/SigmaHQ/sigma/blob/master/{path}"}))
                    n += 1
    except tarfile.TarError as e:
        logger.warning(f"  ⚠️ SigmaHQ 압축 해제 실패: {e}")
        return set()
    logger.info(f"  ✅ SigmaHQ: {n}개 매핑")
    return {"sigma"}


def collect_splunk(index: Dict[str, List[Dict]]) -> Set[str]:
    data = _github_tarball("splunk", "security_content", "Splunk ESCU")
    if data is None:
        return set()
    n = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not (member.isfile() and "/detections/" in member.name
                        and member.name.endswith(".yml")):
                    continue
                f = tar.extractfile(member)
                if not f:
                    continue
                text = f.read().decode("utf-8", errors="ignore")
                cves = cves_in(text)
                if not cves:
                    continue
                path = member.name.split("/", 1)[1] if "/" in member.name else member.name
                ver = version_of("splunk", text)
                for cve in cves:
                    _add(index, cve, rule_license.apply({
                        "engine": "splunk", "source": "Splunk ESCU", "path": path, "ver": ver,
                        "url": f"https://github.com/splunk/security_content/blob/develop/{path}"}))
                    n += 1
    except tarfile.TarError as e:
        logger.warning(f"  ⚠️ Splunk ESCU 압축 해제 실패: {e}")
        return set()
    logger.info(f"  ✅ Splunk ESCU: {n}개 매핑")
    return {"splunk"}


_YARA_FORGE = ("https://github.com/YARAHQ/yara-forge/releases/latest/download/"
               "yara-forge-rules-core.zip")


def collect_yara(index: Dict[str, List[Dict]]) -> Set[str]:
    try:
        resp = requests.get(_YARA_FORGE, timeout=_TIMEOUT,
                            headers={"User-Agent": "argus-rule-index"})
        resp.raise_for_status()
    except requests.exceptions.RequestException as e:
        logger.warning(f"  ⚠️ YARA Forge 다운로드 실패 → 생략: {e}")
        return set()
    n = 0
    try:
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            for name in zf.namelist():
                if not name.endswith(".yar"):
                    continue
                text = zf.read(name).decode("utf-8", errors="ignore")
                for chunk in re.split(r'(?=^rule\s+\w+)', text, flags=re.M):
                    cves = cves_in(chunk, _NAME_CVE)
                    if not cves:
                        continue
                    m = re.search(r'^rule\s+(\w+)', chunk, re.M)
                    rule_name = m.group(1) if m else "?"
                    src = re.search(r'source_url\s*=\s*"([^"]+)"', chunk)
                    author = re.search(r'author\s*=\s*"([^"]+)"', chunk)
                    rule_lic = re.search(r'license_url\s*=\s*"([^"]+)"', chunk)
                    for cve in cves:
                        # 원 저장소 라이선스를 확인하지 못한 룰은 link_only — 본문을 받지도 싣지도 않는다.
                        _add(index, cve, rule_license.apply({
                            "engine": "yara", "source": "YARA Forge", "path": rule_name,
                            "url": src.group(1) if src else _YARA_FORGE,
                            "author": author.group(1) if author else "",
                            "license_url": rule_lic.group(1) if rule_lic else "",
                        }))
                        n += 1
    except zipfile.BadZipFile as e:
        logger.warning(f"  ⚠️ YARA Forge 해제 실패: {e}")
        return set()
    logger.info(f"  ✅ YARA Forge: {n}개 매핑")
    return {"yara"}


def collect_nuclei(index: Dict[str, List[Dict]]) -> Set[str]:
    idx = enrichment_sources.load_nuclei_index()
    if not enrichment_sources.nuclei_ok():
        logger.warning("  ⚠️ nuclei-templates 인덱스를 못 받음 → 생략")
        return set()
    for cve, meta in idx.items():
        path = meta.get("path", "")
        _add(index, cve, rule_license.apply({
            "engine": "nuclei", "source": "nuclei-templates", "path": path,
            "severity": meta.get("severity", ""),
            "url": enrichment_sources.nuclei_template_url(path)}))
    logger.info(f"  ✅ nuclei-templates: {len(idx)}개 매핑")
    return {"nuclei"}


_NETWORK_SOURCES = [
    ("Snort 2.9 Community", "https://www.snort.org/downloads/community/community-rules.tar.gz",
     "community.rules", "snort2"),
    ("Snort 3 Community", "https://www.snort.org/downloads/community/snort3-community-rules.tar.gz",
     "snort3-community.rules", "snort3"),
    ("Snort 2.9 ET Open", "https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules",
     None, "snort2"),
    ("Suricata 5 ET Open", "https://rules.emergingthreats.net/open/suricata-5.0/emerging-all.rules",
     None, "suricata5"),
    ("Suricata 7 ET Open", "https://rules.emergingthreats.net/open/suricata-7.0/emerging-all.rules",
     None, "suricata7"),
]


_SID = re.compile(r'\bsid\s*:\s*(\d+)')


def _network_key(label: str, line: str) -> str:
    m = _SID.search(line)
    if m:
        return f"{label}:sid{m.group(1)}"
    return f"{label}:{hashlib.sha1(line.encode('utf-8', 'ignore')).hexdigest()[:12]}"


def collect_network(index: Dict[str, List[Dict]]) -> Set[str]:
    done: Set[str] = set()
    failed: Set[str] = set()
    for label, url, member_hint, engine in _NETWORK_SOURCES:
        et_open = rule_license.source_of({"engine": engine, "source": label}) == "et-open"
        try:
            resp = requests.get(url, timeout=_TIMEOUT,
                                headers={"User-Agent": "argus-rule-index"})
            if resp.status_code != 200:
                logger.warning(f"  ⚠️ {label} HTTP {resp.status_code} → 생략")
                failed.add(engine)
                continue
            if member_hint:
                content = None
                with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
                    for member in tar.getmembers():
                        if member_hint in member.name:
                            f = tar.extractfile(member)
                            if f:
                                content = f.read().decode("utf-8", errors="ignore")
                            break
                if content is None:
                    logger.warning(f"  ⚠️ {label} 압축 안에 {member_hint} 없음 → 생략")
                    failed.add(engine)
                    continue
            else:
                content = resp.text
        except Exception as e:
            logger.warning(f"  ⚠️ {label} 실패 → 생략: {e}")
            failed.add(engine)
            continue

        n = skipped = 0
        for line in content.splitlines():
            stripped = line.strip()
            # 주석 처리된 룰은 제조사가 기본으로 꺼 둔 룰이다 — 싣지 않는다(INVARIANTS §6-2).
            if not stripped or stripped.startswith("#") or "alert" not in stripped:
                continue
            # ET Open 배포본은 SID 범위마다 라이선스가 다르다 — BSD 범위 밖(GPLv2 · ET Pro)은 싣지 않는다.
            if et_open:
                m = _SID.search(stripped)
                if not rule_license.et_open_sid_ok(int(m.group(1)) if m else None):
                    skipped += 1
                    continue
            key = _network_key(label, stripped)
            for cve in cves_in(stripped, _REF_CVE):
                _add(index, cve, rule_license.apply({"engine": engine, "source": label,
                                                     "path": key, "url": "", "code": stripped}))
                n += 1
        if skipped:
            logger.info(f"  {label}: BSD 범위 밖 SID 룰 {skipped}개는 싣지 않음")
        done.add(engine)
        logger.info(f"  ✅ {label}: {n}개 매핑")
    if failed & done:
        logger.warning(f"  ⚠️ {sorted(failed & done)} 는 소스 일부만 받았다 — "
                       f"직전 인덱스에서 이월한다")
    return done - failed


# ── VulnCheck Initial Access Community — CVE 폴더(feed/cve-…)마다 Snort 2.9 · Suricata · YARA · Sigma 룰 ──────
_VC_OWNER, _VC_REPO, _VC_REF = "vulncheck-oss", "initial-access-community", "main"
_VC_SOURCE = "VulnCheck Community"
# 파일 이름 끝 → 엔진. VulnCheck 는 Snort 판(2.9)만 적고 Suricata 판은 적지 않는다 — Suricata 7.0.3 으로 읽어 보니 116개 중
# 115개가 읽혀(MEASUREMENTS 2026-12-10) Suricata 7 로 싣는다.
_VC_FILES = ((".snort.rule", "snort2"), (".snort.rules", "snort2"),
             (".suricata.rule", "suricata7"), (".suricata.rules", "suricata7"),
             (".yara", "yara"), (".yar", "yara"),
             (".sigma", "sigma"), (".sigma.yml", "sigma"), (".sigma.yaml", "sigma"))
# 폴더 바로 아래 파일만 — 폴더 안의 logs/ · target-…/ 에는 시험용 로그 · 설정(yml)이 있다.
_VC_PATH = re.compile(r"^feed/(cve-\d{4}-\d{4,})/([^/]+)$", re.I)
_ACTION = re.compile(r"\s*(?:alert|drop|reject|sdrop|pass|log)\s", re.I)
_MSG = re.compile(r'\bmsg\s*:\s*"((?:[^"\\]|\\.)*)"')
_YARA_CVE = re.compile(r'^\s*cve\s*=\s*"([^"]*)"', re.M | re.I)
_YARA_RULE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)", re.M)
_YARA_AUTHOR = re.compile(r'^\s*author\s*=\s*"([^"]+)"', re.M)


def vulncheck_engine(name: str) -> Optional[str]:
    low = name.lower()
    for suffix, engine in _VC_FILES:
        if low.endswith(suffix):
            return engine
    return None


def network_rules(text: str) -> List[Tuple[int, int, str]]:
    """파일에 든 네트워크 룰 — (첫 줄, 끝 줄, 본문). 줄 끝 '\\' 로 이어 쓴 룰(VulnCheck)은 이어진 줄까지 한 룰이고, 본문은
    받은 모양 그대로 둔다(Snort 2.9 · Suricata 모두 이어 쓴 룰을 읽는다). 주석 · 빈 줄은 건너뛴다."""
    found: List[Tuple[int, int, str]] = []
    start, lines = 0, []
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not lines:
            if not stripped or stripped.startswith("#"):
                continue
            start = no
        lines.append(line.rstrip())
        if not stripped.endswith("\\"):
            found.append((start, no, "\n".join(lines)))
            lines = []
    if lines:
        found.append((start, start + len(lines) - 1, "\n".join(lines)))
    return [r for r in found if _ACTION.match(r[2])]


def flat(code: str) -> str:
    """이어 쓴 룰을 한 줄로 — CVE · SID 를 찾을 때 쓴다."""
    return re.sub(r"\\[ \t]*\r?\n[ \t]*", " ", code)


def vulncheck_cves(engine: str, text: str, folder_cve: str) -> Set[str]:
    """룰이 맡는 CVE — 폴더의 CVE 와 룰이 스스로 적은 CVE(Snort · Suricata 의 reference:cve 와 msg, YARA 의 meta cve 와 룰 이름,
    Sigma 의 cve. 태그)만. 본문 전체에서 CVE 꼴을 찾으면 참고 링크의 저장소 이름 'php-cve-2026-10961x-lab-poc' 를
    CVE-2026-10961 로 읽는다(2026-12-10 실측, CVE-2026-109618 의 Snort 룰)."""
    found = {folder_cve.upper()}
    if engine in rule_license.NETWORK_ENGINES:
        one = flat(text)
        found |= {"CVE-" + m.group(1) for m in _REF_CVE.finditer(one)}
        for msg in _MSG.findall(one):
            found |= {c.upper() for c in CVE_RE.findall(msg)}
    elif engine == "yara":
        for value in _YARA_CVE.findall(text):
            found |= {c.upper() for c in CVE_RE.findall(value)}
        for name in _YARA_RULE.findall(text):
            found |= {"CVE-" + "-".join(m.groups()) for m in _NAME_CVE.finditer(name)}
    elif engine == "sigma":
        found |= {"CVE-" + m.group(1) for m in _TAG_CVE.finditer(text)}
    return found


def _vulncheck_author(engine: str, text: str) -> str:
    if engine == "yara":
        m = _YARA_AUTHOR.search(text)
        return m.group(1).strip()[:120] if m else ""
    return rule_manager.author_of(text) if engine == "sigma" else ""


def collect_vulncheck(index: Dict[str, List[Dict]]) -> Set[str]:
    data = _github_tarball(_VC_OWNER, _VC_REPO, _VC_SOURCE)
    if data is None:
        return set()
    by_engine: Dict[str, int] = {}
    folders: Set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                path = member.name.split("/", 1)[1] if "/" in member.name else member.name
                m = _VC_PATH.match(path)
                engine = vulncheck_engine(path) if m else None
                if not engine:
                    continue
                f = tar.extractfile(member)
                if not f:
                    continue
                text = f.read().decode("utf-8", errors="ignore")
                url = f"https://github.com/{_VC_OWNER}/{_VC_REPO}/blob/{_VC_REF}/{path}"
                folders.add(m.group(1).upper())
                if engine in rule_license.NETWORK_ENGINES:
                    # 파일 하나에 룰이 여럿이다(시도 · 성공) — 룰마다 SID 로 싣고 링크는 그 룰의 줄을 가리킨다.
                    for first, last, code in network_rules(text):
                        for cve in vulncheck_cves(engine, code, m.group(1)):
                            _add(index, cve, rule_license.apply({
                                "engine": engine, "source": _VC_SOURCE, "path": _network_key(_VC_SOURCE, flat(code)),
                                "url": f"{url}#L{first}-L{last}", "code": code}))
                            by_engine[engine] = by_engine.get(engine, 0) + 1
                    continue
                body = text.strip("\r\n")
                if not body.strip():
                    continue
                for cve in vulncheck_cves(engine, body, m.group(1)):
                    _add(index, cve, rule_license.apply({
                        "engine": engine, "source": _VC_SOURCE, "path": path, "url": url,
                        "ver": version_of(engine, body), "author": _vulncheck_author(engine, body),
                        "code": rule_manager.clip(body)}))
                    by_engine[engine] = by_engine.get(engine, 0) + 1
    except tarfile.TarError as e:
        logger.warning(f"  ⚠️ {_VC_SOURCE} 압축 해제 실패: {e}")
        return set()
    if not by_engine:
        # 저장소 구성이 바뀌어 하나도 못 읽었다 — '룰 없음'으로 만들지 않고 직전 색인에서 이월한다.
        logger.warning(f"  ⚠️ {_VC_SOURCE}: 읽은 룰이 없다(feed/cve-… 구성이 바뀌었는지 확인) → 직전 색인에서 이월")
        return set()
    logger.info(f"  ✅ {_VC_SOURCE}: CVE 폴더 {len(folders)}개 · {sum(by_engine.values())}개 매핑 {by_engine}")
    return {rule_license.SOURCE_UNITS[_VC_SOURCE]}


# ── CrowdSec Hub — 허브 색인(.index.json)에 항목마다 본문(content, base64) · 판 · 라벨이 있다 ─────────────────
# 저장소 전체(2026-12 약 330MB)를 받지 않고 색인 하나(약 4MB)만 받는다.
_CROWDSEC_INDEX = "https://raw.githubusercontent.com/crowdsecurity/hub/master/.index.json"
_CROWDSEC_KINDS = (("appsec-rules", "crowdsec_appsec"), ("scenarios", "crowdsec_scenario"))
_CROWDSEC_AUTHOR = "crowdsecurity"
_CROWDSEC_SOURCE = "CrowdSec"


def crowdsec_cves(name: str, item: Dict) -> Set[str]:
    """항목이 맡는 CVE — 라벨 classification 의 cve.CVE-… 와 이름(vpatch-CVE-2023-35078 · CVE-2023-4911)만.
    본문의 참고 링크에 다른 CVE 가 적히기도 한다(vpatch-CVE-2023-35078 의 rapid7 글 링크는 CVE-2023-35082)."""
    labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
    found: Set[str] = set()
    for tag in labels.get("classification") or []:
        if isinstance(tag, str) and tag.lower().startswith("cve."):
            found |= {c.upper() for c in CVE_RE.findall(tag)}
    return found | {c.upper() for c in CVE_RE.findall(str(name))}


def _crowdsec_body(item: Dict) -> str:
    try:
        return base64.b64decode(str(item.get("content") or "")).decode("utf-8").rstrip()
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""


def collect_crowdsec(index: Dict[str, List[Dict]]) -> Set[str]:
    try:
        resp = requests.get(_CROWDSEC_INDEX, timeout=_TIMEOUT, headers={"User-Agent": "argus-rule-index"})
        resp.raise_for_status()
        hub = resp.json()
    except (requests.exceptions.RequestException, ValueError) as e:
        logger.warning(f"  ⚠️ CrowdSec Hub 색인 다운로드 실패 → 생략: {e}")
        return set()
    done: Set[str] = set()
    for kind, engine in _CROWDSEC_KINDS:
        items = hub.get(kind) if isinstance(hub, dict) else None
        if not isinstance(items, dict) or not items:
            logger.warning(f"  ⚠️ CrowdSec Hub 색인에 {kind} 가 없다 → 이 엔진은 직전 색인에서 이월")
            continue
        n = 0
        for name, item in items.items():
            # crowdsecurity 이름의 항목만 — 다른 작성자의 항목은 저작권자가 달라 싣지 않는다(rule_license 머리말).
            if not isinstance(item, dict) or not str(name).startswith(_CROWDSEC_AUTHOR + "/"):
                continue
            cves = crowdsec_cves(name, item)
            path = str(item.get("path") or "")
            ver = str(item.get("version") or "")
            if not cves or not path or ((item.get("versions") or {}).get(ver) or {}).get("deprecated"):
                continue
            entry = {"engine": engine, "source": _CROWDSEC_SOURCE, "path": path, "ver": ver,
                     "url": f"https://github.com/crowdsecurity/hub/blob/master/{path}",
                     "author": str(item.get("author") or _CROWDSEC_AUTHOR)}
            body = _crowdsec_body(item)
            if body:
                # 본문이 색인에 없으면 싣지 않고 둔다 — 스냅샷을 만들 때 링크에서 받는다(rule_manager._fetch_text).
                entry["code"] = rule_manager.clip(body)
            for cve in cves:
                _add(index, cve, rule_license.apply(entry))
                n += 1
        done.add(engine)
        logger.info(f"  ✅ CrowdSec {kind}: {n}개 매핑")
    return done


# ── SIEM 분석 룰(14차) — Microsoft Sentinel · Google SecOps · Elastic ─────────────────────────────────────────
# 11차에 건수만 재던 시험 출처를 켠다(2026-12-13 검토 · 사용자 결정 — DECISIONS). 저장소가 커서(Sentinel 은 커밋 6만여 개) 압축 파일
# 대신 git 부분 복제(blob 없이 받고 sparse-checkout 으로 룰 파일만)로 받는다 — 2026-12-11 운영 측정에서 출처마다 1~3초.
# CVE 는 룰의 이름 · 태그에서만 찾는다. 설명 · 참고 링크에는 그 룰이 맡지 않는 CVE 가 함께 적힌다 — 같은 저자의 다른 0-day 룰끼리
# 서로의 CVE 를 나열하고(Sentinel 'PolarBear' 룰 5개), 일반 룰이 참고 글의 CVE 를 적고(Elastic DHCP · 컨테이너 룰), 오타가 다른
# 제품의 CVE 를 가리킨다(Sentinel WinRAR 룰 설명의 CVE-2020-20250 은 MikroTik). 이름 · 태그로 붙는 CVE 는 2026-12-13 에 모두
# 사이트 제목 · CVE 레코드와 대조했고, 틀린 것은 아래 _CVE_FIXES 하나였다.
_GIT_TIMEOUT = 900
_GIT_MAX_FILE = 512 * 1024


def _git(args: List[str], cwd: Optional[str] = None) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, timeout=_GIT_TIMEOUT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def sparse_files(url: str, patterns, dest: str) -> Iterator[Tuple[str, str]]:
    """blob 없이 복제하고 patterns(gitignore 꼴)에 맞는 파일만 받아 (저장소 안 경로, 본문)을 돌려준다.
    폐기된 룰(_deprecated/)과 너무 큰 파일은 넘긴다."""
    _git(["clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse", url, dest])
    _git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=dest)
    for root, dirs, files in os.walk(dest):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, dest).replace(os.sep, "/")
            if "/_deprecated/" in f"/{rel}" or os.path.getsize(full) > _GIT_MAX_FILE:
                continue
            with open(full, encoding="utf-8", errors="ignore") as f:
                yield rel, f.read()


# 룰 이름의 CVE 가 오타로 다른 제품을 가리키는 것 — (출처, 룰 이름, 적힌 CVE) → 맞는 CVE. 2026-12-13 에 CVE 레코드로 확인했다:
# 'Flash-CVE-2018-4848' 의 CVE-2018-4848 은 Siemens SCALANCE 스위치이고, 같은 룰의 설명이 적은 Flash 취약점은 CVE-2018-4878 이다.
_CVE_FIXES = {("sentinel", "Flash-CVE-2018-4848", "CVE-2018-4848"): "CVE-2018-4878"}


def _fixed(source: str, name: str, cves: Set[str]) -> Set[str]:
    return {_CVE_FIXES.get((source, name, c), c) for c in cves}


_YAML_KEY = re.compile(r"^([A-Za-z_][\w-]*)\s*:", re.M)


def yaml_top(text: str, key: str) -> str:
    """YAML 최상위 키 하나의 글(값이 여러 줄이면 다음 최상위 키 앞까지) — PyYAML 없이 칸을 가른다. 없으면 ""."""
    for m in _YAML_KEY.finditer(text):
        if m.group(1) == key:
            nxt = _YAML_KEY.search(text, m.end())
            return text[m.end():nxt.start() if nxt else len(text)]
    return ""


def sentinel_rule(text: str) -> Optional[Tuple[str, Set[str]]]:
    """Sentinel 룰 파일 → (이름, CVE). 쿼리가 없는 파일(옛 폴더에 남은 '옮겨 감' 안내 — 2026-12-13 YAML 5,838개 중 522개)은 None."""
    if not yaml_top(text, "query").strip():
        return None
    name = " ".join(yaml_top(text, "name").split()).strip("'\"")
    return name, _fixed("sentinel", name, cves_in(name + "\n" + yaml_top(text, "tags")))


def _elastic_date(meta: Dict) -> str:
    dates = [str(meta.get(k) or "").replace("/", "-") for k in ("creation_date", "updated_date")]
    return max((d for d in dates if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d)), default="")


def elastic_rule(text: str) -> Optional[Tuple[str, Set[str], str]]:
    """Elastic 룰 파일(TOML) → (이름, CVE, 만든 날 · 고친 날 중 늦은 날). 폐기(maturity deprecated) · 읽히지 않는 파일은 None.
    취약점 룰에는 'Vuln: CVE-…' 태그를 단다(2026-12-13 실측 90개)."""
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return None
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    if meta.get("maturity") == "deprecated":
        return None
    rule = doc.get("rule") if isinstance(doc.get("rule"), dict) else doc.get("hunt")
    if not isinstance(rule, dict):
        return None
    name = str(rule.get("name") or "")
    tags = " ".join(str(t) for t in rule.get("tags") or [] if isinstance(t, str))
    return name, _fixed("elastic", name, cves_in(name + "\n" + tags)), _elastic_date(meta)


_YARAL_RULE = re.compile(r"\brule\s+([A-Za-z0-9_]+)\s*\{")
_YARAL_META = re.compile(r"\bmeta\s*:(.*?)\n\s*(?:events|match|outcome|condition|options)\s*:", re.S)


def secops_rule(text: str) -> Optional[Tuple[str, Set[str]]]:
    """Google SecOps 룰 파일(YARA-L) → (이름, CVE). CVE 는 룰 이름(ttp_sharepoint_cve_2025_49706_exploitation) ·
    meta 의 rule_name · tags 에서만."""
    m = _YARAL_RULE.search(text)
    if not m:
        return None
    meta = _YARAL_META.search(text)
    fields = dict(re.findall(r'^\s*([A-Za-z_]+)\s*=\s*"([^"]*)"', meta.group(1), re.M)) if meta else {}
    name = fields.get("rule_name") or m.group(1)
    return name, _fixed("secops", name, cves_in(" ".join((m.group(1), fields.get("rule_name", ""), fields.get("tags", ""))),
                                                _NAME_CVE))


_SIEM = (
    {"engine": "sentinel", "source": "Microsoft Sentinel", "repo": "Azure/Azure-Sentinel", "ref": "master",
     "patterns": ("/Detections/**/*.yaml", "/Hunting Queries/**/*.yaml",
                  "/Solutions/*/Analytic*/**/*.yaml", "/Solutions/*/Hunting*/**/*.yaml")},
    {"engine": "secops", "source": "Google SecOps", "repo": "chronicle/detection-rules", "ref": "main",
     "patterns": ("/rules/**/*.yaral",)},
    {"engine": "elastic", "source": "Elastic", "repo": "elastic/detection-rules", "ref": "main",
     "patterns": ("/rules/**/*.toml", "/rules_building_block/**/*.toml", "/hunting/**/*.toml")},
)


def _siem_entry(src: Dict, path: str, text: str) -> Optional[Tuple[Set[str], Dict]]:
    engine = src["engine"]
    entry = {"engine": engine, "source": src["source"], "path": path,
             "url": f"https://github.com/{src['repo']}/blob/{src['ref']}/{path}"}
    if engine == "elastic":
        # 본문을 싣지 않는다(Elastic License 2.0 — rule_license). 판도 견주지 않는다 — Elastic 은 고친 날을 한꺼번에 바꾼다
        # (2026-09 에 CVE 룰 64개 중 48개). 새 룰 알림이 오래된 룰을 거르도록 만든 날 · 고친 날 중 늦은 날만 남긴다(rule_refresh).
        parsed = elastic_rule(text)
        if parsed is None:
            return None
        name, cves, date = parsed
        if date:
            entry["date"] = date
        if name:
            # 본문이 없어 룰을 가를 것이 이름뿐이다 — 한 CVE 에 룰이 여럿이면(CUPS 5개) 화면 · 알림 · 지시문이 이름으로 적는다.
            entry["title"] = " ".join(name.split())[:200]
        return cves, entry
    parsed = sentinel_rule(text) if engine == "sentinel" else secops_rule(text)
    if parsed is None:
        return None
    body = text.strip("\r\n")
    entry.update({"ver": version_of(engine, body), "code": rule_manager.clip(body)})
    return parsed[1], entry


def collect_siem(index: Dict[str, List[Dict]], fetch=sparse_files) -> Set[str]:
    """세 출처를 차례로 받는다 — 한 출처가 실패하면 그 출처만 직전 색인에서 이월한다(main)."""
    done: Set[str] = set()
    for src in _SIEM:
        files = n = 0
        rules = set()
        try:
            with tempfile.TemporaryDirectory(prefix=f"argus-{src['engine']}-") as tmp:
                for path, text in fetch(f"https://github.com/{src['repo']}.git", src["patterns"], os.path.join(tmp, "repo")):
                    files += 1
                    got = _siem_entry(src, path, text)
                    if not got or not got[0]:
                        continue
                    cves, entry = got
                    rules.add(path)
                    for cve in sorted(cves):
                        _add(index, cve, rule_license.apply(entry))
                        n += 1
        except (OSError, subprocess.SubprocessError) as e:
            detail = getattr(e, "stderr", b"") or b""
            reason = (detail.decode("utf-8", "ignore") if isinstance(detail, bytes) else str(detail)).strip()
            logger.warning(f"  ⚠️ {src['source']} 받기 실패 → 직전 색인에서 이월: {e} {reason[:300]}")
            continue
        if not files:
            # 저장소 구성이 바뀌어 룰 파일을 하나도 못 받았다 — '룰 없음'으로 만들지 않는다.
            logger.warning(f"  ⚠️ {src['source']}: 받은 룰 파일이 없다(폴더 구성이 바뀌었는지 확인) → 직전 색인에서 이월")
            continue
        done.add(src["engine"])
        logger.info(f"  ✅ {src['source']}: 룰 파일 {files:,}개 · CVE 를 맡는 룰 {len(rules)}개 · {n}개 매핑")
    return done


def load_previous() -> Dict[str, List[Dict]]:
    try:
        payload = pages.fetch_published_json("detection-rules.json", timeout=_TIMEOUT)
        if payload is not None:
            prev = (payload or {}).get("rules") or {}
            logger.info(f"  직전 인덱스 로드(배포본): CVE {len(prev):,}건")
            return prev
    except Exception as e:
        logger.warning(f"  직전 인덱스 배포본 로드 실패({e}) → 체크아웃 사본 확인")
    try:
        with open(_OUT, encoding="utf-8") as f:
            prev = (json.load(f) or {}).get("rules") or {}
        logger.info(f"  직전 인덱스 로드(파일): CVE {len(prev):,}건")
        return prev
    except (OSError, ValueError):
        return {}


def carry_missing(index: Dict[str, List[Dict]], prev: Dict[str, List[Dict]],
                  missing: Set[str]) -> int:
    """못 받은 묶음(rule_license.unit_of — 엔진, VulnCheck 는 출처)의 항목을 직전 색인에서 옮긴다."""
    carried = 0
    for cve, entries in prev.items():
        for entry in entries or []:
            if not isinstance(entry, dict) or rule_license.unit_of(entry) not in missing:
                continue
            _add(index, cve, entry)
            carried += 1
    return carried


COLLECTORS = (collect_nuclei, collect_sigma, collect_network, collect_splunk, collect_yara,
              collect_vulncheck, collect_crowdsec, collect_siem)


def main() -> int:
    logger.info("=" * 60)
    logger.info("CVE ↔ 공개 탐지 룰 역인덱스 생성")
    logger.info("=" * 60)

    index: Dict[str, List[Dict]] = {}
    refreshed: Set[str] = set()
    for fn in COLLECTORS:
        try:
            refreshed |= fn(index) or set()
        except Exception as e:
            logger.error(f"{fn.__name__} 실패 → 계속 진행: {e}")

    missing = set(ALL_UNITS) - refreshed
    if missing == ALL_UNITS:
        logger.error("모든 소스가 실패했습니다 — 기존 파일을 덮어쓰지 않고 종료")
        return 1
    if missing:
        logger.warning(f"갱신 못 한 엔진 · 출처 {sorted(missing)} — 직전 인덱스에서 이월한다 "
                       f"(못 받은 것을 '룰 없음'으로 만들지 않는다)")
        prev = load_previous()
        if not prev:
            logger.error("이월할 직전 인덱스도 없습니다 — 덮어쓰지 않고 종료")
            return 1
        # 직전 색인에 없던 출처(새로 넣은 출처의 첫 실패)는 이월할 것이 없어도 나머지로 색인을 만든다.
        carried = carry_missing(index, prev, missing)
        logger.info(f"  이월 {carried:,}개 매핑")

    if not index:
        logger.error("수집된 룰이 없습니다 — 기존 파일을 덮어쓰지 않고 종료")
        return 1

    by_engine: Dict[str, int] = {}
    for entries in index.values():
        for e in entries:
            by_engine[e["engine"]] = by_engine.get(e["engine"], 0) + 1

    payload = {
        "_source": "SigmaHQ · Emerging Threats Open · Snort Community · "
                   "nuclei-templates · Splunk ESCU · YARA Forge · "
                   "VulnCheck Initial Access Community · CrowdSec Hub · "
                   "Microsoft Sentinel · Google SecOps · Elastic detection-rules",
        "_license": "항목마다 license 필드 참조(src/rule_license.py) — 재게시 시 출처 · author · "
                    "라이선스 고지를 함께 싣고, link_only 항목은 본문을 싣지 않는다",
        # 출처마다 라이선스 원문 링크(YARA Forge 룰은 항목마다 license_url).
        "licenses": rule_license.SOURCES,
        "schema": 1,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "engines": by_engine,
        "refreshed": sorted(refreshed),
        "carried": sorted(missing),
        "rules": index,
    }
    os.makedirs(_DATA, exist_ok=True)
    tmp = _OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    os.replace(tmp, _OUT)
    size = os.path.getsize(_OUT) / 1024
    logger.info(f"역인덱스 저장: {_OUT} ({size:,.0f} KB · CVE {len(index):,}건)")
    logger.info(f"엔진별: {by_engine}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
