# AI 분석의 규칙 판 — 분석 없음 NULL · 근거가 바뀌어 다시 만들 분석 0 · 판을 적지 않은 예전 분석 1 · 그 밖은 적힌 판.
# 리포트 보강이 '근거 바뀜(0) → 예전 판' 순서로 다시 만든다(main.refresh_reports, analysis_check.ANALYSIS_RULE).
# 다시 만들기에 REFRESH_TRIES 번 실패한 분석은 줄에서 뺀다(NULL) — 같은 행이 줄 맨 앞을 막지 않게. 근거가 새로 생기면
# 실패 횟수를 지우고 다시 줄에 선다(pipeline._mark_outdated_analysis). 식을 바꾸면 운영 DB 의 컬럼도 다시 만들어야 한다.
REFRESH_TRIES = 3
ANALYSIS_RULE_EXPR = (
    "CASE WHEN json_extract(last_alert_state, '$.analysis') IS NULL THEN NULL "
    f"WHEN coalesce(json_extract(last_alert_state, '$.analysis.refresh_failed'), 0) >= {REFRESH_TRIES} THEN NULL "
    "WHEN json_extract(last_alert_state, '$.analysis.stale') THEN 0 "
    "ELSE coalesce(json_extract(last_alert_state, '$.analysis.rule'), 1) END"
)

STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS cves (
        id                 TEXT PRIMARY KEY,
        cvss_score         REAL    NOT NULL DEFAULT 0,
        epss_score         REAL    NOT NULL DEFAULT 0,
        is_kev             INTEGER NOT NULL DEFAULT 0,
        last_alert_state   TEXT,
        last_alert_at      TEXT,
        has_official_rules INTEGER NOT NULL DEFAULT 0,
        rules_snapshot     TEXT,
        last_rule_check_at TEXT,
        updated_at         TEXT,
        has_vendor         INTEGER NOT NULL DEFAULT 0,
        tier         TEXT    GENERATED ALWAYS AS
                     (json_extract(last_alert_state, '$.tier')) VIRTUAL,
        published    TEXT    GENERATED ALWAYS AS
                     (json_extract(last_alert_state, '$.published')) VIRTUAL,
        has_analysis INTEGER GENERATED ALWAYS AS
                     (json_extract(last_alert_state, '$.analysis') IS NOT NULL) VIRTUAL,
        analysis_rule INTEGER GENERATED ALWAYS AS (""" + ANALYSIS_RULE_EXPR + """) VIRTUAL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_cves_updated_at    ON cves(updated_at)",
    "CREATE INDEX IF NOT EXISTS idx_cves_last_alert_at ON cves(last_alert_at)",
    "CREATE INDEX IF NOT EXISTS idx_cves_tier          ON cves(tier)",
    "CREATE INDEX IF NOT EXISTS idx_cves_published     ON cves(published)",
    "CREATE INDEX IF NOT EXISTS idx_cves_analysis      ON cves(has_analysis, tier)",
    "CREATE INDEX IF NOT EXISTS idx_cves_vendor        ON cves(has_vendor)",
    "CREATE INDEX IF NOT EXISTS idx_cves_cvss          ON cves(cvss_score)",
    "CREATE INDEX IF NOT EXISTS idx_cves_rule_check    ON cves(last_rule_check_at)",
    """
    CREATE TABLE IF NOT EXISTS signal_snapshots (
        source     TEXT PRIMARY KEY,
        digest     TEXT NOT NULL,
        cve_ids    TEXT NOT NULL,
        updated_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS pipeline_state (
        key        TEXT PRIMARY KEY,
        value      TEXT,
        updated_at TEXT
    )
    """,
)

TABLES = ("cves", "signal_snapshots", "pipeline_state")

# 다시 만들 분석을 고르는 인덱스 — 근거 바뀜(0) → 예전 판(1), 그 안에서 KEV → T0 → T1 순서 그대로 읽고 멈춘다.
ANALYSIS_RULE_INDEX = "CREATE INDEX IF NOT EXISTS idx_cves_analysis_rule ON cves(analysis_rule, is_kev DESC, tier)"


def _add_analysis_rule(conn) -> None:
    """2026-12(10차) 전에 만든 표에는 analysis_rule 이 없다 — 연결할 때 붙인다. 생성 컬럼은 VIRTUAL 만 ALTER TABLE 로 붙는다."""
    cols = {row[1] for row in conn.execute("PRAGMA table_xinfo(cves)").fetchall()}
    if "analysis_rule" not in cols:
        conn.execute("ALTER TABLE cves ADD COLUMN analysis_rule INTEGER "
                     f"GENERATED ALWAYS AS ({ANALYSIS_RULE_EXPR}) VIRTUAL")
    conn.execute(ANALYSIS_RULE_INDEX)


def apply(conn) -> None:
    for statement in STATEMENTS:
        conn.execute(statement)
    conn.commit()
    # 붙이지 못해도 파이프라인은 멈추지 않는다 — AI 분석 다시 만들기만 쉰다(main.refresh_reports 가 조회 실패로 건너뛴다).
    try:
        _add_analysis_rule(conn)
        conn.commit()
    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        from logger import logger
        logger.warning(f"DB: analysis_rule 컬럼 · 인덱스를 세우지 못했다 — AI 분석 다시 만들기를 쉰다: {e}")


def counts(conn) -> dict:
    return {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
            for t in TABLES}


def indexes(conn) -> list:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%' "
        "ORDER BY name"
    ).fetchall()
    return [r[0] for r in rows]
