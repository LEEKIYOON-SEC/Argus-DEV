"""탐지 룰 라이선스 — 룰을 싣는 곳(색인 · 스냅샷 · export)이 모두 이 판정 하나를 쓴다.

화면(docs/js/context.js 의 RULE_LICENSE · ruleTerms)은 출처가 정해진 룰을 같은 표기로 적는다.
둘 중 하나를 바꾸면 다른 쪽도 바꾸고 tests/test_rule_license.py · tests/context.test.js 로 맞춰 본다.

원문 확인 (2026-09-29)
  - ET Open: 배포 LICENSE 기준 SID 2000000–2799999 는 BSD (Copyright (c) 2003-2026, Emerging Threats),
    SID 1–3464 · 100000000–100000908 은 GPLv2, 2800000–2900000 은 ET Pro 라이선스다. 색인은 BSD 범위만 싣는다.
  - Snort Community: community.rules 머리말 — GPLv2 (Copyright 2001-2026 Sourcefire, Inc. 및 각 작성자).
    함께 배포되는 VRT 라이선스 §2.3 은 Community Rules 가 그 계약의 대상이 아니라고 적는다.
  - YARA: YARA Forge 는 룰마다 원 저장소의 LICENSE 링크(license_url)만 준다. 저장소별 라이선스는 아래 표로 정하고,
    표에 없는 저장소나 LICENSE 가 없는 저장소(license_url 'N/A')의 룰은 본문 없이 링크만 싣는다.

원문 확인 (2026-12-10)
  - VulnCheck Initial Access Community: 저장소 LICENSE — Apache-2.0 (Copyright 2026 VulnCheck Inc.), NOTICE 파일 없음.
    Snort 2.9 · Suricata · YARA · Sigma 룰을 CVE 폴더(feed/cve-…)마다 싣는다. VulnCheck 블로그 글의 룰은 사이트 이용 조건이
    허락 없는 재게시를 막아 싣지 않는다 — 이 저장소에 올라온 룰만 싣는다.
  - CrowdSec Hub: 저장소 LICENSE — MIT (Copyright (c) 2025 CrowdSecurity). crowdsecurity 이름의 AppSec 룰(가상 패치)과
    시나리오만 싣는다(다른 작성자가 올린 항목은 저작권자가 달라 싣지 않는다).

원문 확인 (2026-12-13, 14차 — 11차에 건수만 재던 시험 출처를 켠다)
  - Microsoft Sentinel(Azure/Azure-Sentinel): 저장소 LICENSE — MIT (Copyright (c) Microsoft Corporation. All rights reserved.).
    룰을 읽는 폴더(Detections · Hunting Queries · Solutions/*/Analytic Rules · Hunting Queries)에는 따로 LICENSE 가 없다
    (다른 LICENSE 는 DataConnectors · Tools · Exchange Security 의 'General Content' 처럼 룰이 아닌 폴더에만 있다).
  - Google SecOps(chronicle/detection-rules): 저장소 LICENSE — Apache-2.0, NOTICE 파일 없음. 룰 파일마다 머리에
    'Copyright 2025 Google LLC' 와 Apache 고지가 있어 본문에 함께 실린다.
  - Elastic(elastic/detection-rules): LICENSE.txt — Elastic License 2.0(호스팅 서비스 제공 제한 · 고지를 지우지 말 것),
    NOTICE.txt 는 'Copyright 2021 Elasticsearch B.V.'. source-available 이라 본문을 싣지 않고 링크만 둔다(11차 결정).
"""
import re
from typing import Dict, List, Optional

SOURCES = {
    "sigma": {"license": "DRL 1.1", "license_url": "https://github.com/SigmaHQ/Detection-Rule-License"},
    "splunk": {"license": "Apache-2.0",
               "license_url": "https://github.com/splunk/security_content/blob/develop/LICENSE"},
    "nuclei": {"license": "MIT",
               "license_url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/LICENSE.md"},
    "et-open": {"license": "BSD", "license_url": "https://rules.emergingthreats.net/open/suricata-7.0/LICENSE"},
    "snort-community": {"license": "GPLv2", "license_url": "https://www.gnu.org/licenses/old-licenses/gpl-2.0.html"},
    "vulncheck-community": {"license": "Apache-2.0",
                            "license_url": "https://github.com/vulncheck-oss/initial-access-community/blob/main/LICENSE"},
    "crowdsec": {"license": "MIT", "license_url": "https://github.com/crowdsecurity/hub/blob/master/LICENSE"},
    "sentinel": {"license": "MIT", "license_url": "https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE"},
    "secops": {"license": "Apache-2.0", "license_url": "https://github.com/chronicle/detection-rules/blob/main/LICENSE"},
    "elastic": {"license": "Elastic License 2.0",
                "license_url": "https://github.com/elastic/detection-rules/blob/main/LICENSE.txt"},
}
# 라이선스 때문에 본문 없이 링크만 두는 출처 — 엔진 때문에 링크만 두는 nuclei(LINK_ONLY_ENGINES)와 따로 센다.
LINK_ONLY_SOURCES = ("elastic",)

# 출처 이름으로 정해지는 곳 — 엔진보다 먼저 본다. 'VulnCheck Community' 는 이름에 community 가 있어도 Snort Community(GPLv2)가
# 아니고, YARA 룰이어도 YARA Forge 처럼 원 저장소를 따로 확인하지 않는다(저장소 하나 · 라이선스 하나).
NAMED_SOURCES = {"VulnCheck Community": "vulncheck-community"}

# YARA 원 저장소(소문자 owner/repo) → (라이선스, 저작권 문구). 그 저장소의 LICENSE 파일을 직접 확인한 것만 적는다.
# 저작권 문구는 LICENSE 에 적힌 그대로다(2026-09-29 확인) — BSD · MIT 는 사본에 이 문구를 유지하라고 적는다.
# DRL 은 작성자 · 룰 링크 · 라이선스로 충분하고, craiu(GPL-3.0) 저장소에는 저작권 문구가 없어 작성자 표기로 대신한다.
YARA_REPOS = {
    "neo23x0/signature-base": ("DRL 1.1", ""),
    "sekoia-io/community": ("DRL 1.1", ""),
    "ditekshen/detection": ("BSD-2-Clause", "Copyright 2021 by ditekSHen (https://github.com/ditekshen/detection)."),
    "volexity/threat-intel": ("BSD-2-Clause", "Copyright 2022 by Volexity, Inc."),
    "elceef/yara-rulz": ("MIT", "Copyright (c) 2022 Marcin Ulikowski"),
    "craiu/yararules": ("GPL-3.0", ""),
}

NETWORK_ENGINES = ("snort2", "snort3", "suricata5", "suricata7")
# CrowdSec — AppSec 룰은 웹 요청을 막는 가상 패치(WAF), 시나리오는 로그에서 공격 행위를 찾아 IP 를 막는다.
CROWDSEC_ENGINES = ("crowdsec_appsec", "crowdsec_scenario")
# SIEM 분석 룰(14차) — Microsoft Sentinel(KQL) · Google SecOps(YARA-L) · Elastic(EQL · ES|QL · KQL). 출처 하나가 엔진 하나다.
SIEM_ENGINES = ("sentinel", "secops", "elastic")
# 스냅샷에 엔진 이름을 키로 싣는 룰(네트워크 룰은 network 목록). 탐지 룰은 엔진마다 목록이다(12차 — 그 전에는 하나씩이라 옛
# 스냅샷 · export 행에는 dict 가 남아 있다, as_list 로 읽는다). nuclei 점검 템플릿은 지금도 하나다.
SINGLE_DETECTION_ENGINES = ("sigma", "yara", "splunk") + CROWDSEC_ENGINES + SIEM_ENGINES
SINGLE_ENGINES = ("sigma", "nuclei", "splunk", "yara") + CROWDSEC_ENGINES + SIEM_ENGINES
LINK_ONLY_ENGINES = ("nuclei",)
# 알림 · 분석 근거에 적는 출처 이름(source_of 값 → 이름).
SOURCE_NAMES = {"et-open": "ET Open", "snort-community": "Snort Community", "vulncheck-community": "VulnCheck",
                "crowdsec": "CrowdSec", "sigma": "SigmaHQ", "splunk": "Splunk ESCU", "yara": "YARA Forge",
                "nuclei": "nuclei-templates", "sentinel": "Microsoft Sentinel", "secops": "Google SecOps",
                "elastic": "Elastic"}
# 알림 · 분석 근거에 적는 엔진 이름(화면은 docs/js/context.js ENGINES).
ENGINE_TITLES = {"sigma": "Sigma", "yara": "YARA", "splunk": "Splunk ESCU", "nuclei": "nuclei",
                 "crowdsec_appsec": "CrowdSec AppSec", "crowdsec_scenario": "CrowdSec 시나리오",
                 "sentinel": "Microsoft Sentinel", "secops": "Google SecOps", "elastic": "Elastic"}
# 색인을 엔진이 아니라 출처로 세는 곳 — 출처 하나가 여러 엔진의 룰을 싣는다(이월 · 엔진별 상한 · 새 출처 알림).
SOURCE_UNITS = {"VulnCheck Community": "vulncheck"}

_GITHUB = re.compile(r"github\.com/+([^/\s]+)/+([^/\s#?]+)", re.I)


def source_of(rule: Dict) -> Optional[str]:
    """룰이 온 곳 — 네트워크 룰은 엔진이 같아도 ET Open(BSD) · Snort Community(GPLv2) · VulnCheck(Apache-2.0)로 나뉜다."""
    named = NAMED_SOURCES.get(rule.get("source") or "")
    if named:
        return named
    engine = rule.get("engine") or ""
    if engine in CROWDSEC_ENGINES:
        return "crowdsec"
    if engine in NETWORK_ENGINES:
        return "snort-community" if "community" in (rule.get("source") or "").lower() else "et-open"
    return engine or None


def unit_of(rule: Dict) -> str:
    """색인에서 함께 받고 함께 이월하는 묶음 — 출처 하나가 여러 엔진을 싣는 곳(VulnCheck)은 출처, 나머지는 엔진."""
    return SOURCE_UNITS.get(rule.get("source") or "") or str(rule.get("engine") or "")


def as_list(value) -> List[Dict]:
    """스냅샷 · export 의 엔진 칸 하나 → 룰 목록. 목록(12차부터) · dict(그 전) · 비었으면 []."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [r for r in value if isinstance(r, dict)]
    return []


def removed(rule: Dict) -> bool:
    """Splunk 가 ESCU 에서 뺀 탐지(저장소 removed/detections, status: removed)인가 — 화면 · 알림 · 지시문에 그렇게 적는다."""
    return (rule.get("engine") or "") == "splunk" and "/removed/detections/" in str(rule.get("url") or "")


def repo_of(url: str) -> str:
    m = _GITHUB.search(url or "")
    return f"{m.group(1)}/{m.group(2)}".lower() if m else ""


def et_open_sid_ok(sid: Optional[int]) -> bool:
    """ET Open 배포본에서 BSD 로 배포되는 SID 범위인가."""
    return sid is not None and 2000000 <= sid <= 2799999


def terms(rule: Dict) -> Dict:
    """룰 하나에 적을 라이선스 — {license, license_url, holder, link_only}. link_only 면 본문을 싣지 않는다.
    holder 는 YARA 원 저장소의 저작권 문구다(ET Open · Snort Community · VulnCheck · CrowdSec · Sentinel 의 저작권 줄은 화면이
    출처로 안다 — docs/js/context.js RULE_LICENSE). Elastic 은 라이선스 때문에(LINK_ONLY_SOURCES) 링크만 둔다."""
    engine = rule.get("engine") or ""
    source = source_of(rule)
    if source == "yara":
        lic_url = str(rule.get("license_url") or "")
        if not lic_url.lower().startswith(("http://", "https://")):
            return {"license": "", "license_url": "", "holder": "", "link_only": True}
        name, holder = YARA_REPOS.get(repo_of(lic_url), ("", ""))
        return {"license": name, "license_url": lic_url, "holder": holder, "link_only": not name}
    base = SOURCES.get(source or "")
    if base is None:
        return {"license": str(rule.get("license") or ""), "license_url": str(rule.get("license_url") or ""),
                "holder": "", "link_only": engine in LINK_ONLY_ENGINES}
    return {"license": base["license"], "license_url": base["license_url"], "holder": "",
            "link_only": engine in LINK_ONLY_ENGINES or source in LINK_ONLY_SOURCES}


def apply(rule: Dict) -> Dict:
    """라이선스 표기를 바로잡은 사본. 본문을 실을 수 없는 룰은 code 를 뺀다. 여러 번 적용해도 결과가 같다.

    license_url · holder(저작권 문구)는 룰마다 다른 YARA Forge 룰에만 남긴다 — 출처가 정해진 룰은 화면이 출처로 안다.
    """
    out = {k: v for k, v in rule.items() if k != "note"}
    t = terms(rule)
    out["license"] = t["license"]
    if source_of(rule) == "yara":
        out["license_url"] = t["license_url"]
        if t["holder"]:
            out["holder"] = t["holder"]
        else:
            out.pop("holder", None)
    else:
        out.pop("license_url", None)
        out.pop("holder", None)
    if t["link_only"]:
        out.pop("code", None)
        out["link_only"] = True
    else:
        out.pop("link_only", None)
    return out
