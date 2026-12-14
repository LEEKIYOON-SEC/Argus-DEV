import os
import sys


class ConfigError(Exception):
    pass


# 번역은 gemma 만 쓴다 — gemini 두 모델은 AI 분석이 쓰는 모델이라 하루 한도(각 500회)를 함께 센다.
# gemma 가 503 이면 gemini 도 대개 503 이라 얻는 것은 적고, 못 한 묶음은 다음 회차가 다시 보낸다(2026-11-29).
_TRANSLATION_CHAIN = (
    ("gemma-4-31b-it", "gemma_31b"),
    ("gemma-4-26b-a4b-it", "gemma_26b"),
)


def _translation_chain():
    only = (os.environ.get("ARGUS_TRANSLATION_MODELS") or "").strip().lower()
    if not only:
        return _TRANSLATION_CHAIN
    picked = tuple(p for p in _TRANSLATION_CHAIN if p[1].startswith(only))
    if not picked:
        raise ConfigError(f"ARGUS_TRANSLATION_MODELS={only!r} 에 맞는 모델이 없다. "
                          f"쓸 수 있는 값: "
                          f"{', '.join(sorted({k.split('_')[0] for _m, k in _TRANSLATION_CHAIN}))}")
    return picked


class ArgusConfig:
    TRANSLATION_MODELS = _TRANSLATION_CHAIN

    ANALYSIS_MODELS = (
        ("gemini-3.5-flash-lite", "gemini_35"),
        ("gemini-3.1-flash-lite", "gemini_31"),
    )

    # Slack 묶음 기준 — 출처 하나에서 한 회차에 새로 생긴 것이 이 건수를 넘거나, 한 회차에 하나씩 보낸 알림이 이 건수에
    # 닿으면 그다음부터는 CVE 마다 보내지 않고 회차 끝에 한 통으로 묶는다. 탐지 룰 갱신 알림도 같은 기준이다.
    # KEV 새 등재(risk.KEV_TRIGGERS)는 늘 하나씩 보낸다(DECISIONS 2026-12-01 '8차').
    ALERTS = {
        "bundle_over": 10,
    }

    ANALYSIS_PARAMS = {
        "temperature": 0.3,
        "top_p": 0.9,
        "max_output_tokens": 4096,
        # 생각 단계(minimal · low · medium · high) — 비우면 보내지 않아 모델 기본값(두 분석 모델 모두 'minimal')으로 돈다.
        # 생각 토큰도 max_output_tokens 에 든다 — 단계를 올리면 출력 한도도 함께 올린다(13차 생각 설정 시험, analysis_trial).
        "thinking_level": None,
        # 모델마다 위 두 값을 덮는다(결정 기록 2026-12-13 15차 · 16차). 3.5 는 시험에서 medium 이 ATT&CK 기법 없는 분석을 30건
        # 중 11 → 3건으로 줄였고 생각 + 출력이 최대 4,336 토큰이라 한도 8,192. 3.1 은 medium 이 검증이 고친 곳을 15 → 12 로
        # 줄였고(최대 1,762 토큰) 두 모델을 같은 한도로 둔다. high 는 3.1 이 16,384 한도까지 생각해 답이 잘렸다.
        "by_model": {
            "gemini-3.5-flash-lite": {"thinking_level": "medium", "max_output_tokens": 8192},
            "gemini-3.1-flash-lite": {"thinking_level": "medium", "max_output_tokens": 8192},
        },
    }

    PERFORMANCE = {
        "max_workers": 4,

        "fast_max_changes": 1500,
        "fast_deadline_minutes": 5,
        "snapshot_cap": 80,

        "bulk_deadline_minutes": 38,
        # 공식 룰 재확인 몫(분) — 무거운 신호 대조가 이만큼 남기고 멈춘다. 재확인은 대조 · 묶음 알림 바로 뒤, AI 분석 · 번역보다
        # 먼저 돈다 — 분석 · 번역이 시간 예산을 다 써도 재확인을 건너뛰지 않는다(16차, 결정 기록 2026-12-13).
        "rule_recheck_reserve_minutes": 5,
        "translation_batch_size": 6,
        "translation_concurrency": 4,
        "translation_backfill_pool": 200,

        "translation_minutes": int(os.environ.get("ARGUS_TRANSLATION_MINUTES", "18")),
        "translation_daily_reserve": 0.15,
        # 먼저 번역하는 '최근 공개'의 범위(일) — 알림 등급(T0 · T1)은 공개일과 상관없이 먼저 한다.
        "translation_priority_days": 30,
        # '제품 이름 + 취약점' 제목을 회차마다 다시 만드는 최대 건수 — 다른 번역을 다 하고 남은 한도 안에서만.
        "translation_regen_per_run": 60,

        "analysis_per_run": 100,
        # AI 분석 다시 만들기(근거 바뀜 → 예전 판, main.refresh_reports) — 회차당 상한과, 새 알림 분석 몫으로 남겨 두는
        # 하루 한도(두 모델 합 1,000회 중). 평소 새 고위험 알림은 하루 10~60건이다(MEASUREMENTS 2026-12-08).
        # 다시 만들기는 bulk-lane 맨 끝이라(17차) 재확인 · 새 분석 · 번역을 다 하고 남은 시간만 쓴다 — 상한은 회차당 최대치다.
        # 16차 반영 뒤 첫 회차는 38분 중 23분을 쓰고 15분이 남았다(실측 2026-12-14). bulk-lane 은 예약대로 매시 돌지 않고
        # 하루 3~9번(최근 사흘은 3번 안팎)이라 하루 몫은 새 알림 몫(analysis_refresh_reserve)이 먼저 막는다.
        "analysis_refresh_per_run": 100,
        "analysis_refresh_reserve": 300,
        # 예전 판 분석(판이 analysis_check.ANALYSIS_RULE 보다 낮은 것)도 다시 만드는가 — 끄면 근거가 바뀐 분석만 다시 만든다.
        # 13차(판 9) 반영 때 꺼 두고 생각 설정 시험(analysis_trial)으로 두 모델의 설정을 정한 뒤 16차에 켰다(결정 기록 2026-12-13).
        "analysis_refresh_old": True,
        "max_rule_recheck": 400,
        "max_rule_refresh": 400,

        "max_consecutive_failures": 3,
        "quarantine_retry_hours": 24,
    }

    REQUIRED_ENV_VARS = [
        "GH_TOKEN",
        "SLACK_WEBHOOK_URL",
        "GEMINI_API_KEY"
    ]

    STORE_ENV_VARS = {
        "turso": ["TURSO_DATABASE_URL", "TURSO_AUTH_TOKEN"],
    }


    def __init__(self):
        self._validate_environment()
        self.TRANSLATION_MODELS = _translation_chain()


    def required_env_vars(self):
        store = (os.environ.get("ARGUS_STORE") or "turso").strip().lower()
        return self.REQUIRED_ENV_VARS + self.STORE_ENV_VARS.get(store, [])


    def _validate_environment(self):
        missing = []

        for var in self.required_env_vars():
            value = os.environ.get(var)
            if not value or value.strip() == "":
                missing.append(var)
        
        if missing:
            error_msg = f"""
❌ 필수 환경 변수가 설정되지 않았습니다:
{chr(10).join(f'  - {var}' for var in missing)}

GitHub Actions Secrets에 다음 변수들을 추가해주세요.
"""
            raise ConfigError(error_msg)


try:
    config = ArgusConfig()
except ConfigError as e:
    print(f"\n{e}\n")
    sys.exit(1)
