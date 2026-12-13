import requests
import os
import re
import time
import threading
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

import package_index
import risk
import rule_license
from pages import cve_url as _cve_url
from logger import logger


class NotifierError(Exception):
    pass


# Slack 한도 — section 글 3000자 · header 150자 · 버튼 URL 3000자. 넘으면 메시지 전체가 400 으로 거부된다.
_SECTION_MAX = 2900
_HEADER_MAX = 150
_URL_MAX = 3000
_FENCE = "`" * 3


def esc(text) -> str:
    """mrkdwn 에 넣을 바깥 글(제목 · 제품 · 룰 본문) — Slack 이 요구하는 세 글자만 바꾼다."""
    return str(text if text is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def clip(text: str, limit: int) -> str:
    text = str(text)
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def http_url(url) -> str:
    """버튼 · 링크에 쓸 수 있는 주소만 돌려준다 — http(s) 이고 공백 · 꺾쇠 · 세로줄이 없고 한도 안."""
    url = str(url or "").strip()
    if not re.match(r"^https?://[^\s<>|]+$", url, re.I) or len(url) > _URL_MAX:
        return ""
    return url


def _rule_block(label: str, rule: Dict) -> str:
    head = f"*🟢 {esc(label)}* ({esc(rule.get('source', ''))})"
    code = str(rule.get('code') or '').strip()
    if not code:
        url = http_url(rule.get('url'))
        return f"{head}\n<{url}|원문 보기>" if url else head
    preview = code[:800] + "\n..." if len(code) > 800 else code
    preview = esc(preview).replace(_FENCE, "` ` `")  # 본문 안의 코드 울타리가 블록을 닫지 않게
    return f"{head}\n{_FENCE}{preview}{_FENCE}"


_ITEMS_SHOWN = 8


class SlackNotifier:
    RETRY_DELAYS = (2, 5, 10)


    def __init__(self, bundle_over: Optional[int] = None):
        self.webhook_url = os.environ.get("SLACK_WEBHOOK_URL")

        if not self.webhook_url:
            raise NotifierError("SLACK_WEBHOOK_URL이 설정되지 않음")

        if bundle_over is None:
            from config import config
            bundle_over = config.ALERTS["bundle_over"]
        self.bundle_over = int(bundle_over)
        # 회차 하나 동안의 묶음 — 레인마다 회차 시작에 새로 만든다.
        self._held: Dict[str, Dict] = {}
        self._sent_now = 0
        self._lock = threading.Lock()

        logger.info("Slack Notifier 초기화 완료")


    def _send_slack_with_retry(self, payload: dict, context: str = "Slack") -> bool:
        attempts = len(self.RETRY_DELAYS) + 1
        for attempt in range(attempts):
            try:
                response = requests.post(self.webhook_url, json=payload, timeout=10)
                if 400 <= response.status_code < 500 and response.status_code != 429:
                    # 내용이 잘못된 메시지(invalid_blocks 등)는 다시 보내도 같다.
                    logger.error(f"{context} 전송 거부 (HTTP {response.status_code}): "
                                 f"{str(response.text)[:200]}")
                    return False
                response.raise_for_status()
                return True
            except requests.exceptions.RequestException as e:
                logger.warning(f"{context} 전송 실패 (시도 {attempt + 1}/{attempts}): {e}")
                if attempt == attempts - 1:
                    logger.error(f"{context} 전송 최종 실패: {e}")
                    return False
                time.sleep(self.RETRY_DELAYS[attempt])


    def should_hold(self) -> bool:
        """이번 회차에 하나씩 보낸 알림(KEV 새 등재 제외)이 묶음 기준에 닿았는가 — 닿았으면 그다음부터는 묶는다."""
        with self._lock:
            return self._sent_now >= self.bundle_over


    def send_alert(self, cve_data: Dict, reason: str, tier: str = risk.T2,
                   kev_new: bool = False) -> bool:
        if tier not in risk.ALERTING_TIERS:
            return True
        ok = self._send_immediate(cve_data, reason, tier)
        if ok and not kev_new:
            with self._lock:
                self._sent_now += 1
        return ok


    def hold_alert(self, cve_data: Dict, reason: str, tier: str, source: str = "",
                   new_triggers: Iterable[str] = ()) -> None:
        """하나씩 보내지 않고 회차 끝 묶음(send_digest)에 넣는다. 같은 CVE 가 한 회차에 두 번 들어오면 한 줄로 합친다."""
        cve_id = cve_data['id']
        with self._lock:
            item = self._held.get(cve_id)
            if item is not None:
                item["new_triggers"] = sorted(set(item["new_triggers"]) | set(new_triggers))
                return
            self._held[cve_id] = {
                "id": cve_id,
                "title_ko": cve_data.get('title_ko') or cve_data.get('title') or 'N/A',
                "cvss": cve_data.get('cvss') or 0,
                "tier": tier,
                "reason": reason,
                "source": source or "CVE 레코드 변경",
                "url": _cve_url(cve_id),
                "new_triggers": sorted(set(new_triggers)),
            }


    def held_alerts(self) -> List[Dict]:
        with self._lock:
            return [dict(item) for item in self._held.values()]


    @staticmethod
    def _fixed_target(cve_id: str) -> str:
        pkgs = package_index.fixes_for(cve_id)
        picks = []
        for pkg, eco_map in sorted(pkgs.items()):
            for eco, fixes in sorted((eco_map or {}).items()):
                good = [f for f in (fixes or []) if f]
                if good:
                    picks.append(f"`{pkg}` {eco} → *{good[0]}*")
            if len(picks) >= 3:
                break
        if not picks:
            return ""
        more = " …" if len(pkgs) > len(picks) else ""
        return " / ".join(picks[:3]) + more


    @staticmethod
    def _attack_conditions(cve_data: Dict) -> str:
        m = risk.parse_vector(cve_data.get('cvss_vector'))
        if not m:
            return ""
        parts = []
        av = {"N": "네트워크", "A": "인접 네트워크", "L": "로컬", "P": "물리 접근"}.get(m.get("AV"))
        if av:
            parts.append(av)
        if m.get("PR") == "N":
            parts.append("인증 불필요")
        elif m.get("PR") in ("L", "H"):
            parts.append("인증 필요")
        if m.get("UI") == "N":
            parts.append("사용자 관여 없음")
        elif m.get("UI") in ("R", "A", "P"):
            parts.append("사용자 관여 필요")
        if m.get("AC") == "L" or m.get("AT") == "N":
            parts.append("조건 단순")
        return " · ".join(parts)


    @staticmethod
    def _indicators(cve_data: Dict) -> str:
        bits = []
        cvss = cve_data.get('cvss') or 0
        if cvss:
            ver = str(cve_data.get("cvss_version") or "").strip()
            bits.append(f"CVSS {cvss}" + (f" (v{ver})" if ver else ""))
        pct = cve_data.get('epss_percentile') or 0
        epss = cve_data.get('epss') or 0
        if pct:
            bits.append(f"EPSS {epss * 100:.1f}% (상위 {max(0.1, (1 - pct) * 100):.1f}%)")
        elif epss:
            bits.append(f"EPSS {epss * 100:.1f}%")
        if cve_data.get('has_metasploit_module'):
            bits.append("Metasploit 모듈")
        if cve_data.get('has_nuclei_template'):
            bits.append("nuclei 템플릿")
        if cve_data.get('ai_discovered'):
            bits.append(f"AI 발견({cve_data.get('ai_program', 'AI')})")
        if cve_data.get('has_public_exploit'):
            bits.append("ExploitDB")
        if cve_data.get('has_poc'):
            bits.append("PoC")
        return " · ".join(bits)


    def _send_immediate(self, cve_data: Dict, reason: str, tier: str) -> bool:
        try:
            cve_id = cve_data['id']
            title = cve_data.get('title_ko') or cve_data.get('title') or 'N/A'
            head = "🚨 즉시 대응" if tier == risk.T0 else "⚠️ 악용 임박"

            lines = [f"*{esc(clip(title, 300))}*", ""]
            lines.append(f"*무엇이 바뀌었나* · {esc(reason)}")

            affected = [a for a in (cve_data.get('affected') or []) if isinstance(a, dict)]
            if affected:
                shown = []
                for a in affected[:2]:
                    vendor = str(a.get('vendor') or '').strip()
                    product = str(a.get('product') or '').strip()
                    versions = str(a.get('versions') or '').strip()
                    name = f"{vendor} {product}".strip() or product or vendor
                    if name and name.lower() not in ('unknown', 'n/a'):
                        shown.append(esc(clip(name, 120))
                                     + (f" ({esc(clip(versions, 200))})" if versions and
                                        versions != '정보 없음' else ""))
                if shown:
                    more = f" 외 {len(affected) - len(shown)}건" if len(affected) > len(shown) else ""
                    lines.append(f"*영향* · {' / '.join(shown)}{more}")

            target = self._fixed_target(cve_id)
            if target:
                lines.append(f"*패치 목표* · {target}")

            cond = self._attack_conditions(cve_data)
            if cond:
                lines.append(f"*공격 조건* · {cond}")

            ind = self._indicators(cve_data)
            if ind:
                lines.append(f"*지표* · {ind}")

            due = cve_data.get('kev_due_date')
            if due:
                lines.append(f"*CISA 조치 기한* · {esc(due)}")

            blocks = [
                {"type": "header",
                 "text": {"type": "plain_text", "text": clip(f"{head}: {cve_id}", _HEADER_MAX)}},
                {"type": "section",
                 "text": {"type": "mrkdwn", "text": clip("\n".join(lines), _SECTION_MAX)}},
            ]

            elements = []
            report_url = _cve_url(cve_data['id'])
            if report_url:
                elements.append({"type": "button", "style": "danger",
                                 "text": {"type": "plain_text", "text": "상세 리포트"},
                                 "url": report_url})
            elements.append({"type": "button",
                             "text": {"type": "plain_text", "text": "CVE 원문"},
                             "url": f"https://www.cve.org/CVERecord?id={cve_id}"})
            # 참고 링크는 CVE 레코드에 적힌 그대로다 — 주소 꼴이 아닌 것이 하나 섞여도 알림 전체가 거부된다.
            # 첫 링크가 벤더 권고라는 보장이 없어 '참고 링크'라고 적는다.
            ref = next((u for u in map(http_url, cve_data.get('references') or []) if u), "")
            if ref:
                elements.append({"type": "button",
                                 "text": {"type": "plain_text", "text": "참고 링크"},
                                 "url": ref})
            blocks.append({"type": "actions", "elements": elements[:3]})

            credits = ["출처: CISA KEV · EPSS(FIRST.org)"]
            if cve_data.get('is_vulncheck_kev'):
                credits.append("This product uses VulnCheck KEV")
            if cve_data.get('has_nuclei_template'):
                credits.append("nuclei-templates(ProjectDiscovery, MIT)")
            if cve_data.get('ai_program') == "Anthropic CVD":
                credits.append("Anthropic Disclosure Ledger")
            blocks.append({"type": "context",
                           "elements": [{"type": "mrkdwn", "text": " · ".join(credits)}]})

            ok = self._send_slack_with_retry({"blocks": blocks}, f"즉시 알림 ({cve_id})")
            if ok:
                logger.info(f"Slack 즉시 알림: {cve_id} [{tier}] {reason}")
            return ok

        except Exception as e:
            logger.error(f"Slack 즉시 알림 실패: {e}")
            return False


    @staticmethod
    def _dashboard_button(dashboard_url: Optional[str]) -> List[Dict]:
        url = http_url(dashboard_url)
        if not url:
            return []
        return [{"type": "actions", "elements": [
            {"type": "button", "style": "primary",
             "text": {"type": "plain_text", "text": "📊 대시보드"}, "url": url}]}]


    def send_digest(self, dashboard_url: Optional[str] = None) -> bool:
        """회차 끝 묶음 — 하나씩 보내지 않은 알림만 담는다. 묶인 것이 없으면 보내지 않는다(T2 관찰 등록 · 이미 하나씩 보낸
        알림을 되풀이하는 요약은 2026-12 8차에서 없앴다). 보낸 뒤에만 묶음을 비운다 — 실패하면 부른 쪽이 이력을 남기지 않는다."""
        rows = self.held_alerts()
        if not rows:
            logger.debug("묶음 알림: 보낼 것 없음")
            return True

        try:
            t0 = sum(1 for r in rows if r.get('tier') == risk.T0)
            t1 = sum(1 for r in rows if r.get('tier') == risk.T1)
            sources = Counter(r.get('source') or "CVE 레코드 변경" for r in rows)

            lines = [f"*알림 {len(rows)}건을 하나씩 보내지 않고 묶었습니다* — 한꺼번에 들어온 것이 많을 때"]
            lines.append("• 출처: " + " · ".join(f"{esc(s)} {n}건" for s, n in sources.most_common()))
            if t0:
                lines.append(f"• 🚨 *T0 관측된 악용:* {t0}건")
            if t1:
                lines.append(f"• ⚠️ *T1 악용 임박:* {t1}건")

            rows.sort(key=lambda r: (risk.tier_rank(r.get('tier', risk.T2)), -(r.get('cvss') or 0), r['id']))
            items = []
            for r in rows[:_ITEMS_SHOWN]:
                link = f" <{r['url']}|상세>" if r.get('url') else ""
                items.append(f"• `{r['id']}` {esc(clip(r.get('reason', ''), 160))}"
                             f" — {esc(clip(r.get('title_ko', ''), 48))}{link}")
            if len(rows) > _ITEMS_SHOWN:
                items.append(f"  … 외 {len(rows) - _ITEMS_SHOWN}건 — 대시보드에서 확인")

            blocks = [
                {"type": "header",
                 "text": {"type": "plain_text", "text": clip(f"📦 Argus 묶음 알림 ({len(rows)}건)", _HEADER_MAX)}},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(lines), _SECTION_MAX)}},
                {"type": "divider"},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(items), _SECTION_MAX)}},
                {"type": "context", "elements": [{"type": "mrkdwn",
                                                  "text": "CISA · VulnCheck KEV 새 등재는 묶지 않고 따로 보냅니다."}]},
            ] + self._dashboard_button(dashboard_url)

            ok = self._send_slack_with_retry({"blocks": blocks}, "묶음 알림")
            if ok:
                logger.info(f"Slack 묶음 알림 전송: {len(rows)}건 ({dict(sources)})")
                with self._lock:
                    self._held = {}
            return ok

        except Exception as e:
            logger.error(f"묶음 알림 생성 에러: {e}")
            return False


    def send_pipeline_warning(self, title: str, detail: str) -> bool:
        try:
            return self._send_slack_with_retry({
                "blocks": [
                    {"type": "header",
                     "text": {"type": "plain_text", "text": clip(title, _HEADER_MAX)}},
                    {"type": "section",
                     "text": {"type": "mrkdwn", "text": clip(detail, _SECTION_MAX)}},
                ]
            }, "파이프라인 경고")
        except Exception as e:
            logger.error(f"파이프라인 경고 알림 실패: {e}")
            return False


    def send_official_rule_update(self, cve_id: str, title: str, rules_info: Dict, dashboard_url: Optional[str] = None) -> bool:
        try:
            blocks = [
                {"type": "header", "text": {"type": "plain_text", "text": clip(f"✅ 공식 룰 발견: {cve_id}", _HEADER_MAX)}},
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*{esc(clip(title, 300))}*\n\n이전 리포트에 공개 탐지 룰이 없던 취약점에 대해 *공식 검증된 룰*이 새로 발견되었습니다."}},
                {"type": "divider"}
            ]

            # 룰마다 본문 칸 하나 — 엔진마다 첫 룰을 먼저, 모두 _FOUND_BODIES 개까지. 탐지 룰을 상한 없이 실어(11차 보완 2 · 12차)
            # 한 CVE 에 수백 개일 수 있다 — 다 실으면 Slack 메시지 칸 상한(50)을 넘어 전송이 실패하고, 실패한 알림은 다음 확인 때
            # 다시 보내 같은 실패가 되풀이된다.
            found: List[Tuple[str, str, Dict]] = []
            for key in rule_license.SINGLE_DETECTION_ENGINES:
                for rule in rule_license.as_list(rules_info.get(key)):
                    gone = " (Splunk 가 제거한 룰)" if rule_license.removed({**rule, "engine": key}) else ""
                    found.append((key, rule_license.ENGINE_TITLES.get(key, key) + gone, rule))
            for net_rule in (rules_info.get('network') or []):
                if not isinstance(net_rule, dict) or not net_rule.get('code'):
                    continue
                engine = str(net_rule.get('engine') or '')
                found.append((engine, engine.upper(), net_rule))
            firsts, rest, engines = [], [], []
            for engine, label, rule in found:
                (rest if engine in engines else firsts).append((label, rule))
                if engine not in engines:
                    engines.append(engine)
            for label, rule in (firsts + rest)[:self._FOUND_BODIES]:
                blocks.append({"type": "section", "text": {
                    "type": "mrkdwn", "text": clip(_rule_block(label, rule), _SECTION_MAX)}})
            if len(found) > self._FOUND_BODIES:
                blocks.append({"type": "section", "text": {"type": "mrkdwn", "text":
                               f"… 외 {len(found) - self._FOUND_BODIES}개 — 전체 룰은 상세 리포트의 탐지 룰 칸에 있습니다."}})
            rule_count = len(found)

            # nuclei 는 대상에 요청을 보내 확인하는 점검 템플릿이라 탐지 룰로 세지 않는다 — 함께 찾았으면 이름을 달리해 덧붙인다.
            if rules_info.get('nuclei'):
                blocks.append({"type": "section", "text": {
                    "type": "mrkdwn", "text": _rule_block("nuclei 점검 템플릿 (탐지 룰 아님)", rules_info['nuclei'])}})

            blocks.append({"type": "divider"})
            blocks.append({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"엔진 {len(engines)}개 · 공식 룰 {rule_count}개 발견. 위 룰을 복사하여 보안 장비에 등록하세요."}]
            })

            if dashboard_url:
                blocks.append({
                    "type": "actions",
                    "elements": [
                        {"type": "button", "text": {"type": "plain_text", "text": "대시보드에서 보기"}, "url": dashboard_url, "style": "primary"}
                    ]
                })

            success = self._send_slack_with_retry({"blocks": blocks}, f"공식 룰 알림 ({cve_id})")
            if success:
                logger.info(f"공식 룰 발견 알림 전송: {cve_id} (엔진 {len(engines)}개 · 룰 {rule_count}개)")
            return success

        except Exception as e:
            logger.error(f"공식 룰 알림 실패: {e}")
            return False


    def send_official_rule_digest(self, items: List[Dict], dashboard_url: Optional[str] = None) -> bool:
        """한 회차에 탐지 룰이 처음 생긴 CVE 가 묶음 기준을 넘으면 한 통으로 — items 는 {id, title, engines, url}."""
        if not items:
            return True
        try:
            lines = [f"*공개 탐지 룰이 처음 생긴 CVE {len(items)}건* — 한 번에 많아 하나씩 보내지 않고 묶었습니다"]
            rows = []
            for i in items[:_ITEMS_SHOWN]:
                engines = " · ".join(i.get("engines") or [])
                url = http_url(i.get("url"))
                link = f" <{url}|상세>" if url else ""
                rows.append(f"• `{i['id']}` {esc(clip(i.get('title') or i['id'], 48))} — {esc(clip(engines, 120))}{link}")
            if len(items) > _ITEMS_SHOWN:
                rows.append(f"  … 외 {len(items) - _ITEMS_SHOWN}건 — 대시보드에서 확인")

            blocks = [
                {"type": "header", "text": {"type": "plain_text", "text": clip(f"✅ 공식 룰 발견 {len(items)}건 (묶음)", _HEADER_MAX)}},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(lines), _SECTION_MAX)}},
                {"type": "divider"},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(rows), _SECTION_MAX)}},
                {"type": "context", "elements": [{"type": "mrkdwn", "text":
                 "룰 본문 · 출처 · 라이선스는 CVE 마다 상세 리포트의 탐지 룰 칸에 있습니다."}]},
            ] + self._dashboard_button(dashboard_url)

            ok = self._send_slack_with_retry({"blocks": blocks}, "공식 룰 발견 묶음")
            if ok:
                logger.info(f"공식 룰 발견 묶음 전송: CVE {len(items)}건")
            return ok

        except Exception as e:
            logger.error(f"공식 룰 발견 묶음 실패: {e}")
            return False


    _CHANGES_SHOWN = 12
    _BODIES_SHOWN = 3
    _FOUND_BODIES = 6


    def send_rule_update(self, cve_id: str, title: str, changes: List[Dict],
                         dashboard_url: Optional[str] = None) -> bool:
        """탐지 룰이 이미 있던 CVE 의 룰이 새 판이 되거나 새 룰이 붙었을 때 — CVE 하나에 한 통.
        changes 는 rule_refresh.changes 가 만든 줄(kind · label · text · rule)이다."""
        try:
            lines = [f"*{esc(clip(title, 300))}*", ""]
            for c in changes[:self._CHANGES_SHOWN]:
                kind = "갱신" if c.get("kind") == "updated" else "새 룰"
                lines.append(f"*{kind}* · {esc(clip(c.get('text', ''), 300))}")
            if len(changes) > self._CHANGES_SHOWN:
                lines.append(f"… 외 {len(changes) - self._CHANGES_SHOWN}건")

            blocks = [
                {"type": "header", "text": {"type": "plain_text", "text": clip(f"🔄 탐지 룰 갱신: {cve_id}", _HEADER_MAX)}},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(lines), _SECTION_MAX)}},
                {"type": "divider"},
            ]
            shown = 0
            for c in changes:
                rule = c.get("rule")
                # 본문이 있는 룰은 본문을, 링크만 싣는 룰(Elastic 새 룰 — 14차)은 원문 링크를 싣는다.
                if not isinstance(rule, dict) or not (str(rule.get("code") or "").strip() or rule.get("link_only")):
                    continue
                blocks.append({"type": "section", "text": {
                    "type": "mrkdwn", "text": clip(_rule_block(c.get("label") or "", rule), _SECTION_MAX)}})
                shown += 1
                if shown >= self._BODIES_SHOWN:
                    break
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text":
                           "보안 장비에 등록한 룰을 새 판으로 바꾸세요. 출처 · 라이선스 · 전체 본문은 상세 리포트의 탐지 룰 칸에 있습니다."}]})
            url = http_url(dashboard_url)
            if url:
                blocks.append({"type": "actions", "elements": [
                    {"type": "button", "style": "primary",
                     "text": {"type": "plain_text", "text": "상세 리포트"}, "url": url}]})

            ok = self._send_slack_with_retry({"blocks": blocks}, f"탐지 룰 갱신 알림 ({cve_id})")
            if ok:
                logger.info(f"탐지 룰 갱신 알림 전송: {cve_id} ({len(changes)}줄)")
            return ok

        except Exception as e:
            logger.error(f"탐지 룰 갱신 알림 실패: {e}")
            return False


    def send_rule_update_digest(self, items: List[Dict], dashboard_url: Optional[str] = None) -> bool:
        """한 회차에 룰이 바뀐 CVE 가 묶음 기준을 넘으면 한 통으로 — items 는 {id, title, changes, url}."""
        if not items:
            return True
        try:
            updated = sum(1 for i in items if any(c.get("kind") == "updated" for c in i.get("changes") or []))
            added = sum(1 for i in items if any(c.get("kind") == "added" for c in i.get("changes") or []))
            lines = [f"*탐지 룰이 바뀐 CVE {len(items)}건* — 한 번에 많아 하나씩 보내지 않고 묶었습니다",
                     f"• 룰 갱신 {updated}건 · 새 룰 {added}건 (CVE 기준)"]
            rows = []
            for i in items[:_ITEMS_SHOWN]:
                changes = i.get("changes") or []
                first = clip(changes[0].get("text", ""), 120) if changes else ""
                more = f" 외 {len(changes) - 1}건" if len(changes) > 1 else ""
                url = http_url(i.get("url"))
                link = f" <{url}|상세>" if url else ""
                rows.append(f"• `{i['id']}` {esc(clip(i.get('title') or i['id'], 48))} — {esc(first)}{more}{link}")
            if len(items) > _ITEMS_SHOWN:
                rows.append(f"  … 외 {len(items) - _ITEMS_SHOWN}건 — 대시보드에서 확인")

            blocks = [
                {"type": "header", "text": {"type": "plain_text", "text": clip(f"🔄 탐지 룰 갱신 {len(items)}건 (묶음)", _HEADER_MAX)}},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(lines), _SECTION_MAX)}},
                {"type": "divider"},
                {"type": "section", "text": {"type": "mrkdwn", "text": clip("\n".join(rows), _SECTION_MAX)}},
                {"type": "context", "elements": [{"type": "mrkdwn", "text":
                 "보안 장비에 등록한 룰을 새 판으로 바꾸세요. 룰 본문은 CVE 마다 상세 리포트의 탐지 룰 칸에 있습니다."}]},
            ] + self._dashboard_button(dashboard_url)

            ok = self._send_slack_with_retry({"blocks": blocks}, "탐지 룰 갱신 묶음")
            if ok:
                logger.info(f"탐지 룰 갱신 묶음 전송: CVE {len(items)}건 (갱신 {updated} · 새 룰 {added})")
            return ok

        except Exception as e:
            logger.error(f"탐지 룰 갱신 묶음 실패: {e}")
            return False
