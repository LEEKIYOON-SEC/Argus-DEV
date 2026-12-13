import os
import re
import json
import time
from google import genai
from google.genai import types as genai_types
from typing import Dict, Iterable, List, Optional, Tuple
from fields import meaningful
from logger import logger
from config import config
from rate_limiter import rate_limit_manager, gemini_error_kind, gemini_backoff
import analysis_check
import translation


class AnalyzerError(Exception):
    pass


# 지시문에 넣는 근거의 상한 — 영향 제품 · 수정 버전 표가 수백 줄인 CVE(리눅스 커널 등)도 지시문 길이를 지킨다.
_MAX_DESC = 4000
_MAX_AFFECTED = 25   # 분석 대상 CVE 의 영향 제품 줄 수 p99 가 20줄이다(MEASUREMENTS 2026-12-08)
_MAX_FIX_PACKAGES = 8
# 패키지마다 서로 다른 수정 버전 수 — 같은 버전을 준 배포판은 한 줄로 묶는다. 배포판 몇 곳만 앞에서부터 자르면
# 같은 버전만 되풀이되고 다른 버전(더 새 수정판)이 빠졌다(CVE-2021-41773: Alpine 2.4.50-r0 만 4번, openSUSE 2.4.51 빠짐).
_MAX_FIX_VERSIONS = 6
_MAX_REFERENCES = 5
_MAX_RULES = 6
# 영향 제품 한 줄의 버전 글 상한 — 시스코 IOS 처럼 단일 버전을 수백 개 나열한 줄이 4만 자를 넘었다(MEASUREMENTS 2026-12-08).
_MAX_VERSIONS_TEXT = 300

_TACTICS = ("Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, "
            "Stealth, Defense Impairment, Credential Access, Discovery, Lateral Movement, Collection, "
            "Command and Control, Exfiltration, Impact")


def _join(values: Iterable, cap: int) -> str:
    values = [str(v) for v in values if str(v or "").strip()]
    more = len(values) - cap
    return ", ".join(values[:cap]) + (f" (+{more} more)" if more > 0 else "")


def _clip_versions(text: str) -> str:
    """'12.2(15)B (단일 버전), 12.2(16)B1 (단일 버전), …' — 쉼표로 나뉜 항목 경계에서 자르고 남은 수를 적는다."""
    if len(text) <= _MAX_VERSIONS_TEXT:
        return text
    items = text.split(", ")
    kept: List[str] = []
    size = 0
    for item in items:
        if kept and size + len(item) + 2 > _MAX_VERSIONS_TEXT:
            break
        kept.append(item)
        size += len(item) + 2
    if len(kept) == 1 and len(kept[0]) > _MAX_VERSIONS_TEXT:
        return kept[0][:_MAX_VERSIONS_TEXT].rstrip() + "…"
    rest = len(items) - len(kept)
    return ", ".join(kept) + (f", … (+{rest} more)" if rest > 0 else "")


def _fix_line(pkg: str, ecos) -> str:
    """'- apache2: 2.4.50-r0 (Alpine ×15) · 2.4.50-1 (Debian ×3) · 2.4.51-1.1 (openSUSE)' — 많이 쓰인 버전부터. 버전이 없으면 ''."""
    by_version: Dict[str, List[str]] = {}
    for eco, vers in (ecos.items() if isinstance(ecos, dict) else ()):
        family = str(eco).split(":", 1)[0].strip() or str(eco)
        for v in vers if isinstance(vers, list) else []:
            v = str(v or "").strip()
            if v:
                by_version.setdefault(v, []).append(family)
    order = sorted(by_version.items(), key=lambda kv: -len(kv[1]))
    parts = []
    for v, families in order[:_MAX_FIX_VERSIONS]:
        counts: Dict[str, int] = {}
        for f in families:
            counts[f] = counts.get(f, 0) + 1
        parts.append(f"{v} ({', '.join(f'{f} ×{n}' if n > 1 else f for f, n in counts.items())})")
    if not parts:
        return ""
    more = len(order) - _MAX_FIX_VERSIONS
    return f"- {pkg}: {' · '.join(parts)}" + (f" (+{more} more versions)" if more > 0 else "")


def facts_of(cve: Dict, fixes: Optional[Dict] = None, rules: Optional[List[str]] = None,
             lifecycle: Optional[List[str]] = None) -> str:
    """분석 지시문의 근거 — 저장된 상태 · 수정 버전 사전 · 찾은 공개 탐지 룰 · 제품 수명주기. 없는 값은 'none' 으로 적는다(없음 ≠ 안전).

    대응 방안 · 노출 확인 · 탐지 방법의 버전 숫자 검증(analysis_check.check_items)도 이 글을 기준으로 한다.
    lifecycle 은 lifecycle_facts.lines_for 의 줄 — None 이면(판정을 못 했으면) 수명주기 칸을 두지 않는다.
    """
    lines = ["[CVE]", f"ID: {cve.get('id') or 'N/A'}"]
    desc = str(cve.get("description") or "").strip()
    lines.append(f"Description: {desc[:_MAX_DESC] if desc and desc != 'N/A' else 'N/A'}")

    cwes = []
    for raw in cve.get("cwe") or []:
        cwe_id = str(raw or "").strip().upper()
        if re.match(r"^CWE-\d+$", cwe_id):
            name = translation.cwe_official(cwe_id)
            cwes.append(f"{cwe_id} ({name})" if name else cwe_id)
    lines.append(f"CWE: {'; '.join(cwes) if cwes else 'N/A'}")

    score = float(cve.get("cvss") or 0.0)
    vector = str(cve.get("cvss_vector") or "").strip()
    cvss = f"{score:.1f}" if score > 0 else "N/A"
    lines.append(f"CVSS: {cvss}" + (f" ({vector})" if vector and vector != "N/A" else " (vector N/A)"))

    rows = [a for a in cve.get("affected") or [] if isinstance(a, dict)]
    lines.append("Affected products:" if rows else "Affected products: N/A")
    for a in rows[:_MAX_AFFECTED]:
        who = " ".join(x for x in (meaningful(a.get("vendor")), meaningful(a.get("product"))) if x) or "N/A"
        lines.append(f"- {who}: {_clip_versions(meaningful(a.get('versions'))) or 'N/A'}")
    if len(rows) > _MAX_AFFECTED:
        lines.append(f"- (+{len(rows) - _MAX_AFFECTED} more)")

    fixed = [line for line in (_fix_line(str(pkg), ecos) for pkg, ecos in
                               (fixes.items() if isinstance(fixes, dict) else ())) if line]
    lines.append("Fixed versions (OSV / Linux distributions):" if fixed else "Fixed versions (OSV / Linux distributions): none")
    lines += fixed[:_MAX_FIX_PACKAGES]
    if len(fixed) > _MAX_FIX_PACKAGES:
        lines.append(f"- (+{len(fixed) - _MAX_FIX_PACKAGES} more packages)")

    refs = [str(r) for r in cve.get("references") or [] if str(r or "").startswith("http")]
    lines.append("References:" if refs else "References: none")
    lines += [f"- {r}" for r in refs[:_MAX_REFERENCES]]

    exploited = []
    if cve.get("is_kev"):
        due = str(cve.get("kev_due_date") or "").strip()
        line = "- CISA KEV: 등재 (실제 악용 확인)"
        if due:
            line += f"; 미 연방기관 대응 기한 {due}"
        if cve.get("is_kev_ransomware"):
            line += "; 랜섬웨어 캠페인 사용 확인"
        exploited.append(line)
    if cve.get("is_vulncheck_kev"):
        exploited.append("- VulnCheck KEV: 등재 (악용 근거)")
    if cve.get("ssvc_exploitation") == "active":
        exploited.append("- CISA SSVC 판정: 악용 진행 중")
    lines.append("")
    lines.append("[Exploitation evidence]" if exploited else "[Exploitation evidence]: none reported")
    lines += exploited

    # SSVC 값은 한국어로 준다 — 영어 값(active · total …)을 주면 모델이 '진행 중(active)' 처럼 옮겨 쓴다(2026-12-10 운영).
    ssvc = []
    for key, (label, words) in analysis_check.SSVC_KO.items():
        value = str(cve.get(key) or "").strip()
        if value:
            ssvc.append(words.get(value.lower()) or f"{label} {value}")
    if ssvc:
        lines.append(f"CISA SSVC 판정: {' · '.join(ssvc)}")
    epss = float(cve.get("epss") or 0.0)
    if epss > 0:
        pct = float(cve.get("epss_percentile") or 0.0)
        lines.append(f"EPSS (30일 안에 악용될 확률): {epss:.5f}"
                     + (f" (백분위 {pct:.4f})" if pct > 0 else ""))

    weapon = []
    mods = [m for m in cve.get("metasploit_modules") or [] if m]
    if cve.get("has_metasploit_module") or mods:
        weapon.append(f"- Metasploit 모듈: {_join(mods, 3) or '있음'}")
    if cve.get("has_public_exploit"):
        url = str(cve.get("_exploit_db_url") or "").strip()
        weapon.append(f"- Exploit-DB 등재: {url or '있음'}")
    if cve.get("has_nuclei_template"):
        sev = str(cve.get("nuclei_severity") or "").strip()
        weapon.append("- nuclei 점검 템플릿: 있음" + (f" (심각도 {sev})" if sev else ""))
    pocs = [p for p in cve.get("poc_urls") or [] if p]
    if cve.get("has_poc") or pocs:
        weapon.append(f"- 공개 PoC 저장소: {f'{len(pocs)}개' if pocs else '있음'}" + (f" (예: {pocs[0]})" if pocs else ""))
    lines.append("")
    lines.append("[Weaponization]" if weapon else "[Weaponization]: none reported")
    lines += weapon

    found = [r for r in rules or [] if r][:_MAX_RULES]
    lines.append("")
    lines.append("[Public detection rules found]" if found else "[Public detection rules found]: none found")
    lines += [f"- {r}" for r in found]

    if lifecycle is not None:
        lines.append("")
        lines.append("[Product lifecycle (endoflife.date)]" if lifecycle else
                     "[Product lifecycle (endoflife.date)]: not matched (unknown — not proof that it is supported)")
        lines += lifecycle
    return "\n".join(lines)


class Analyzer:
    def __init__(self, thinking_level: Optional[str] = None, max_output_tokens: Optional[int] = None,
                 models: Optional[Iterable] = None):
        """thinking_level · max_output_tokens · models 는 생각 설정 시험(analysis_trial)이 바꿔 부른다 — 주면 모든 모델에 그 값을
        쓴다. 운영은 config 값 그대로(모델별 설정 ANALYSIS_PARAMS['by_model'], 없으면 기본값)."""
        gemini_key = os.environ.get("GEMINI_API_KEY")
        if not gemini_key:
            raise AnalyzerError("GEMINI_API_KEY not found")
        try:
            self.gemini_client = genai.Client(
                api_key=gemini_key,
                http_options=genai_types.HttpOptions(timeout=120_000),
            )
        except Exception:
            self.gemini_client = genai.Client(api_key=gemini_key)
        # 시험이 준 값 — 비면 모델마다 config 값(settings_for)
        self.thinking_level = thinking_level
        self.max_output_tokens = max_output_tokens
        self.models = tuple(models) if models is not None else tuple(config.ANALYSIS_MODELS)
        # 마지막 호출의 토큰 · 끝난 이유 · 걸린 시간(초) — 시험 도구가 읽는다
        self.last_meta: Dict = {}
        logger.info("Analyzer initialized (" + " → ".join(self._label(m) for m, _key in self.models) + ")")


    def settings_for(self, model: str) -> Tuple[Optional[str], int]:
        """모델의 (생각 단계, 출력 한도) — 시험이 준 값 → 모델별 설정(by_model) → 기본값 순서. 단계가 비면 설정을 보내지 않는다
        (모델 기본값, gemini-3.5 · 3.1-flash-lite 는 'minimal')."""
        params = config.ANALYSIS_PARAMS
        own = (params.get("by_model") or {}).get(model) or {}
        level = self.thinking_level if self.thinking_level is not None else own.get("thinking_level", params.get("thinking_level"))
        limit = self.max_output_tokens or own.get("max_output_tokens") or params["max_output_tokens"]
        return level, int(limit)


    def _label(self, model: str) -> str:
        level, limit = self.settings_for(model)
        return f"{model} 생각 {level or '기본값'} · 출력 {limit}"


    def _generate_config(self, model: str):
        params = config.ANALYSIS_PARAMS
        level, limit = self.settings_for(model)
        extra = {}
        if level:
            extra["thinking_config"] = genai_types.ThinkingConfig(thinking_level=level)
        return genai_types.GenerateContentConfig(
            temperature=params["temperature"],
            top_p=params["top_p"],
            max_output_tokens=limit,
            response_mime_type="application/json",
            safety_settings=[genai_types.SafetySetting(
                category="HARM_CATEGORY_DANGEROUS_CONTENT",
                threshold="BLOCK_NONE"
            )],
            automatic_function_calling=genai_types.AutomaticFunctionCallingConfig(
                disable=True
            ),
            **extra,
        )


    @staticmethod
    def _meta_of(response, started: float, model: str) -> Dict:
        usage = getattr(response, "usage_metadata", None)
        meta = {"model": model, "seconds": round(time.time() - started, 2)}
        for key, name in (("prompt", "prompt_token_count"), ("output", "candidates_token_count"),
                          ("thoughts", "thoughts_token_count"), ("total", "total_token_count")):
            value = getattr(usage, name, None) if usage is not None else None
            meta[key] = value if isinstance(value, int) else None
        try:
            reason = response.candidates[0].finish_reason
            meta["finish"] = str(getattr(reason, "name", reason) or "")
        except (AttributeError, IndexError, TypeError):
            meta["finish"] = ""
        return meta


    def analyze_cve(self, cve_data: Dict, facts: Optional[str] = None) -> Dict:
        """모델 답(JSON) 그대로 — 공격 단계 검증 · 시나리오 글은 analysis_check.finalize 가 만든다."""
        logger.info(f"Analyzing {cve_data['id']} with AI...")
        prompt = self._build_analysis_prompt(facts if facts is not None else facts_of(cve_data))

        for model, limiter_key in self.models:
            result = self._analyze_with_gemini(cve_data, prompt, model, limiter_key)
            if result is not None:
                return result
            logger.warning(f"{cve_data['id']}: {model} 분석 불가 → 다음 단계")

        logger.warning(f"{cve_data['id']}: 분석 2단 모두 실패 — 저장하지 않는다 "
                       f"(다음 회차가 다시 대상으로 잡는다)")
        return {}

    _GEMINI_ATTEMPTS = 3


    def _analyze_with_gemini(self, cve_data: Dict, prompt: str,
                             model: str, limiter_key: str) -> Optional[Dict]:
        if not self.gemini_client or not model:
            return None
        if rate_limit_manager.is_rpd_exhausted(limiter_key):
            logger.warning(f"{cve_data['id']}: {model} 일일 한도 소진")
            return None

        for attempt in range(1, self._GEMINI_ATTEMPTS + 1):
            try:
                if not rate_limit_manager.check_and_wait(limiter_key):
                    return None
                started = time.time()
                response = self.gemini_client.models.generate_content(
                    model=model,
                    contents=prompt,
                    config=self._generate_config(model),
                )
                tokens = 0
                usage = getattr(response, "usage_metadata", None)
                if usage is not None:
                    tokens = getattr(usage, "total_token_count", 0) or 0
                rate_limit_manager.record_call(limiter_key, tokens_used=tokens)
                self.last_meta = self._meta_of(response, started, model)

                result = self._extract_json((response.text or "").strip())
                if result is None or not self._validate_analysis_result(result):
                    logger.warning(f"{cve_data['id']}: {model} 파싱/검증 실패 (끝난 이유 {self.last_meta.get('finish') or '-'} · "
                                   f"생각 {self.last_meta.get('thoughts')} · 출력 {self.last_meta.get('output')} 토큰)")
                    self.last_meta["parsed"] = False
                    return None
                self.last_meta["parsed"] = True
                logger.info(f"{cve_data['id']}: Analysis complete (model={model})")
                return result

            except Exception as e:
                kind = gemini_error_kind(str(e))
                self.last_meta = {"model": model, "error": f"{kind}: {str(e)[:200]}"}
                if kind == "rpd":
                    rate_limit_manager.mark_rpd_exhausted(limiter_key)
                    logger.warning(f"{cve_data['id']}: {model} 일일 한도 소진")
                    return None
                if kind in ("rate", "transient") and attempt < self._GEMINI_ATTEMPTS:
                    wait = gemini_backoff(kind, attempt, str(e))
                    logger.warning(f"{cve_data['id']}: {model} {kind} 오류"
                                   f"({attempt}/{self._GEMINI_ATTEMPTS}) → {wait:.0f}s 후 재시도")
                    time.sleep(wait)
                    continue
                logger.warning(f"{cve_data['id']}: {model} 분석 실패({kind}): {e}")
                return None
        return None


    def _extract_json(self, text: str) -> Optional[Dict]:
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        cleaned = re.sub(r"```(?:json)?\s*\n?", "", text).strip()
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            pass

        match = re.search(r'\{[\s\S]*\}', text)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass

        return None


    def _build_analysis_prompt(self, facts: str) -> str:
        return f"""
You are a senior vulnerability analyst writing for a Korean security operations team.
Analyze the CVE below using ONLY the facts given. A section marked "none" means no data was found — it is not proof of safety.

=== RULES (apply to every field) ===
1. Use only the facts below. Never invent product versions, function names, file paths, dates, numbers, threat actors or campaigns.
2. When something is inferred from the CWE or the CVSS vector rather than stated in the facts, mark it: write "[추정]" in root_cause / impact, and set "inferred": true on the attack step.
3. Real-world exploitation may be stated ONLY when [Exploitation evidence] lists it. Weaponization (Metasploit, Exploit-DB, nuclei, PoC) means attack code is public — it does not mean exploitation was observed.
4. Every version number you write must appear in the facts (Affected products or Fixed versions). Otherwise write "제조사 권고문의 수정 버전" without a number.
5. Write Korean sentences and do not copy English phrases from the facts into your answer. Keep dates exactly as written in the facts (YYYY-MM-DD).
6. Name each exploitation source exactly as [Exploitation evidence] lists it. CISA KEV is the U.S. government (CISA) catalog and the only source that gives a remediation due date. VulnCheck KEV is a separate catalog run by the company VulnCheck — it is not a U.S. government list and has no due date. The CISA SSVC line is CISA's assessment that exploitation is ongoing, not a catalog listing. Mention a due date or the U.S. government only when the CISA KEV line is present.
7. Never write CVSS metric codes or vector strings (for example AV:N, PR:L, UI:R, C:H/I:H/A:H or CVSS:3.1/...) in any field. They are only for you to read; describe the condition in plain Korean words of your own.
8. Say that a product or release is end of life only when [Product lifecycle] lists it as EOL or the description says it is no longer supported.
===

{facts}

=== TASKS ===
1. root_cause — the technical root cause, based on the description and CWE. Name functions or components only if they appear in the description.

2. exploitation — if [Exploitation evidence] lists anything, one Korean sentence on the exploitation status and urgency, naming each source as listed (e.g. the CISA KEV due date, ransomware use). Otherwise "".

3. attack_steps — the attack flow in MITRE ATT&CK Enterprise terms: 1 to 4 steps, only as many as the facts support. Do not pad to reach a number.
   - tactic: exactly one name from this list: {_TACTICS}.
     (Stealth = hiding activity, e.g. obfuscation, masquerading, indicator removal. Defense Impairment = disabling or weakening security controls. Both were formerly "Defense Evasion", which no longer exists.)
   - technique / technique_name: an ATT&CK Enterprise technique or sub-technique ID and its official English name, belonging to that same tactic. Use "" when no technique fits well — an empty technique is better than a wrong one.
   - description: Korean — what the attacker does in this step, grounded in the facts.
   - inferred: true when the step is not directly stated in the facts.
   - The first step must match the CVSS Attack Vector: AV:N = over the network (e.g. Initial Access — T1190 for an exposed service, T1189 or T1566 when user interaction is required); AV:A = adjacent network; AV:L = local access already obtained (start at Execution or Privilege Escalation); AV:P = physical access.
   - Add an Impact step only when the facts support a concrete final effect, and give it the technique that names that effect: service crash or outage → T1499 (host) or T1498 (network); data deletion → T1485; encryption for ransom → T1486; data or configuration tampering → T1565; website defacement → T1491; cryptomining or abuse of computing resources → T1496; service stop → T1489; shutdown or reboot → T1529; firmware damage → T1495. The step description must say that effect in plain words.
   - Arbitrary code execution and taking control of a system are not Impact effects — describe them under Execution (e.g. T1059, T1203). A generic sentence such as "confidentiality, integrity and availability are affected" is not a step; leave it out. Credential theft, privilege escalation and valid-account use are not Impact either.

4. impact — concrete operational and business consequences (what data could be exposed or altered, which service could stop, compliance impact). Do not repeat the exploitation status here — the exploitation field carries it. Do not restate CVSS metric names or values.

5. mitigation — what the reader should do now: 3 to 5 Korean action items in the order below, most urgent first. Each item is one concrete action, and no two items say the same thing:
   - First: update to a fixed version from Fixed versions / Affected products (e.g. "X 이상으로 업데이트"), or apply the vendor advisory (cite a References URL when one is an advisory). If CISA KEV gives a due date, put it in this item as a fact — the deadline U.S. federal agencies were given — not as a deadline for the reader; most due dates have already passed. Cite the advisory only in this item.
   - Then at least one workaround that reduces exposure until the update is applied — a different action from the update. Repeating the update or the advisory is not a workaround, and neither is a detection rule. Pointing to the advisory's workaround section is not one either — write the action itself. Choose it by this vulnerability's component and the CVSS vector in the facts (the codes below are only for choosing — do not write them); when the facts name no specific mitigation, use the matching line below rather than leaving the workaround out:
     · AV:N — restrict network access to the vulnerable service, port or management interface to trusted sources; disable the vulnerable feature or protocol; replace an insecure protocol such as Telnet with SSH; block the exploit path at a WAF or IPS.
     · AV:A — restrict access from the adjacent network (the same LAN segment, Wi-Fi or Bluetooth) or turn the affected interface off when it is not needed.
     · AV:L — limit local logins and running untrusted programs to trusted users, and disable the vulnerable driver, module or feature when it is not needed.
     · AV:P — restrict physical access to the device and the use of removable media.
     · UI:R — block or restrict opening the untrusted file, link or content that triggers it (e.g. documents from unknown senders, Flash, ActiveX, macros).
     · If the description in the facts names a mitigation or configuration change, use it.
   - If [Exploitation evidence] lists anything, one item to check exposed systems for signs of compromise (logs, unexpected accounts, files or processes). This item is required whenever there is exploitation evidence — do not drop it to make room for more workarounds.
   - If [Product lifecycle] lists an affected release as EOL, one item to move to a release that is still supported (name one only if [Product lifecycle] or Fixed versions lists it).
   - Detection rules do not belong here — put them in detection.
   - No generic filler such as security training, regular audits or "keep systems up to date".

6. exposure — 1 to 3 Korean items that help the reader decide whether their own systems are affected:
   - the affected products and version ranges exactly as written in Affected products or Fixed versions;
   - any condition the description gives for the flaw to apply (a feature, setting, role, platform or deployment that must be present);
   - the lifecycle status of the affected releases when [Product lifecycle] lists it.
   Describe how to check in plain words. Do not write shell commands, file paths or settings that the facts do not mention.

7. detection — 0 to 4 Korean items on how to detect exploitation attempts or a compromise:
   - If [Public detection rules found] lists rules, one item that names the engines and rules to deploy, copied from that list. Never invent rule names or SID numbers.
   - Concrete clues written in the description (an endpoint, parameter, file name, process or error message) and the log source where they would appear. Mark a clue inferred from the CWE or the vector rather than written in the facts with "[추정]".
   - Return an empty list when the facts support nothing specific — no generic advice such as watching logs.

[Language]
- Write every value in Korean (한국어), except technique IDs, official technique names, tactic names, product names, URLs and code identifiers.
- Keep security terms in English or common Korean transliteration ("SQL Injection" / "SQL 인젝션", "Buffer Overflow" / "버퍼 오버플로우"). Do not coin literal translations such as "완충 범람".

[Output]
Return ONLY this JSON object (keys in English), with no markdown fences or text outside it:
{{
  "root_cause": "한국어",
  "exploitation": "한국어 한 문장 또는 빈 문자열",
  "attack_steps": [
    {{"tactic": "<tactic name from the list>", "technique": "<T-ID or empty>", "technique_name": "<official name or empty>", "description": "한국어", "inferred": true}}
  ],
  "impact": "한국어",
  "mitigation": ["한국어", "한국어", "한국어"],
  "exposure": ["한국어"],
  "detection": ["한국어"]
}}
"""


    def _validate_analysis_result(self, result: Dict) -> bool:
        if not isinstance(result, dict):
            logger.warning("analysis result is not an object")
            return False
        for key in ("root_cause", "impact"):
            if not isinstance(result.get(key), str) or not result[key].strip():
                logger.warning(f"Missing required key: {key}")
                return False
        if not isinstance(result.get("mitigation"), list):
            logger.warning("mitigation must be a list")
            return False
        steps = result.get("attack_steps")
        if not isinstance(steps, list) or not any(
                isinstance(s, dict) and str(s.get("description") or "").strip()
                and str(s.get("tactic") or "").strip() for s in steps):
            logger.warning("attack_steps must hold at least one step with a tactic and a description")
            return False
        return True
