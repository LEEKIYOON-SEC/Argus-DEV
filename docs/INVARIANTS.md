# Argus 지킬 규칙

깨지면 버그가 되는 규칙만 둡니다. **왜** 그렇게 정했는지는 [결정 기록](DECISIONS.md), 근거가 된 **숫자**는
[실측 기록](MEASUREMENTS.md)에 있습니다.

- 코드를 고치기 전에 이 문서를 먼저 봅니다. 규칙을 바꾸면 이 문서를 고치고 결정 기록에 한 항목을 더합니다.
- 설정값은 숫자를 적지 않고 `src/config.py` 의 키 이름만 적습니다 — 값은 코드가 정본입니다.
- '검사' 칸은 그 규칙을 지키는 검사 파일입니다(`tests/`, 이 저장소에만 있다). '—' 는 지키는 검사가 없다는 뜻입니다.
- 2026-11-30 에 규칙 · 결정 기록 · 실측 기록 셋으로 나눴습니다. 나누기 전 한 문서는 `git show ea47309:docs/INVARIANTS.md`,
  코드에서 걷어 낸 원래 주석은 `git show fb314b4:src/risk.py` 처럼 git 이력에 있습니다.

---

## 1. 수집 (`feed.py` · `fast_lane.py`)

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **CVSS 는 전 버전을 모아 가장 높은 점수를 쓴다** (`collect_cvss` · `pick_cvss`). `baseScore` 가 없는 껍데기 블록은 건너뛴다 | 4.0 과 3.x 는 산식이 달라 둘 다 가진 레코드는 대개 값이 다르다. 4.0 만 보면 같은 취약점을 남들보다 안전하다고 말한다. 껍데기에서 멈추면 뒤의 멀쩡한 3.1 을 못 본다 | — |
| 화면 · 리포트 · Slack 에 **어느 버전 점수인지 적는다** | NVD 의 9.9(3.1)를 본 사람이 우리 화면의 9.4(4.0)를 보면 무엇이 맞는지 알 수 없다 | — |
| 워터마크는 배치의 `fetchTime` 으로 잡는다. 항목의 `dateUpdated` 가 아니다 | 배치 시각보다 `dateUpdated` 가 뒤처진 항목이 유실된다 | — |
| 시간이 모자라 **손대지 못한 CVE 는 실패로 세지 않는다** — 워터마크만 붙잡는다(`plan_watermark` 의 `deferred_at`) | 바쁜 회차가 이어지면 멀쩡한 CVE 가 격리돼 워터마크가 지나친다 | test_fast_lane |
| 실패가 `max_consecutive_failures` 번 쌓이면 격리하고, 격리 기간(`quarantine_retry_hours`)이 끝나면 **변경분에 다시 넣어** 시도한다(`_retry_quarantined`). 또 실패하면 격리 시각을 갱신하고, 일곱 번 더 실패하면 놓는다. 성공하면 실패 횟수 · 격리에서 뺀다 | 워터마크가 지나친 CVE 는 레코드가 다시 바뀌지 않는 한 변경분에 나오지 않아 '격리 뒤 재시도'가 일어나지 않는다 | test_fast_lane |
| 따라잡기 구간(`feed.CATCHUP_MAX_HOURS`)을 다 봤는데 배치가 없으면 워터마크를 **구간 끝**으로 옮긴다(deltaLog 가 구간을 덮었을 때만) | 같은 구간만 되풀이해 영영 따라잡지 못한다 | test_fast_lane |
| 상한(`fast_max_changes`) 절단은 **배치 경계에서만** 한다. 상한에 걸린 배치는 통째로 넣는다(`feed.cap_by_batch`) | 유실 — 워터마크는 배치 시각 하나라 다음 실행이 그 배치를 통째로 건너뛴다 | — |
| delta ZIP 은 그날 자정부터의 **누적**이라 하루에 하나만 받는다 | 같은 내용을 몇 번씩 받는다 | — |
| `parse_record()` 는 네트워크를 쓰지 않는다 | fast-lane 데드라인이 무의미해진다 | — |

**옛 행 소급 (`src/backfill_cvss.py`)** — 대상은 `cvss_version` 키가 없는 행(옛 코드가 쓴 행)과 점수가 0 인 행. cvelistV5 를
다시 읽고, 거기에 점수가 없으면 NVD 를 한 번 더 본다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **점수를 내리지 않는다** | NVD 로 채운 점수는 cvelistV5 에 없다. 내리기를 허용하면 멀쩡한 9.8 이 0.0 으로 지워진다(진짜 하향은 delta 피드가 고친다) | — |
| 점수가 안 변해도 **`cvss_version` 키를 반드시 심는다** | 대상을 고르는 기준이 그 키라, 매 실행이 같은 행을 다시 받는다(수렴하지 않는다) | — |
| **CVSS 2.0 은 3.x/4.0 이 하나도 없을 때만** 쓴다. 어느 버전인지 함께 적는다 | 척도가 달라 한 `max` 로 비교할 수 없다. 2.0 을 아예 버리면 관측된 악용 수백 건이 계속 N/A 다 | — |
| NVD 조회는 **시간 예산**과 **연속 실패 중단**을 둔다 | 키가 없으면 건당 수 초라 잡 타임아웃을 넘긴다. 403 이 쏟아지면 회차를 통째로 버린다 | — |
| 티어는 **저장된 state 그대로**에서 다시 센다. 수집기를 다시 돌리지 않는다 | 다시 받다 한 소스가 실패하면 신호가 사라져 위험을 낮춰 부른다 | — |
| `updated_at` 을 갱신하지 않는다 | 보존 정책이 그 값으로 나이를 세므로 많은 행의 나이가 한꺼번에 초기화된다 | — |
| `notifier` 를 import 하지 않는다 — CVSS 가 건드리는 트리거(`cvss_critical_remote` · `unscored_major_cna`)는 둘 다 T2 라 이 도구는 Slack 을 만들 수 없다 | 알림 등급이 아닌 도구가 알림을 보낸다 | — (이 성질을 지키던 `tests/test_backfill_cvss.py` 는 2026-09-04 검사 정리 때 지워졌다) |

점수를 찾으면 `unscored_major_cna`(점수 미부여 — 재평가 대기, T2) 사유가 사라져 T2 → T3 로 내려가는 행이 생긴다. 정상이다.
v2 벡터는 `PR` 대신 `Au` 를 써서 `is_remote_unauth` 가 거짓이므로 2.0 점수로는 `cvss_critical_remote` 가 켜지지 않는다 — 점수만
채우고 판정은 건드리지 않는다.

---

### 2-1. GitHub Actions 예약과 번역 예산

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **처리량을 예약 회차 수로 계산하지 않는다** — GitHub 은 cron 대로 띄우지 않는다(부하가 높으면 늦추거나 버린다. 실제 간격은 실측 기록) | 회차당 고정값 × 예약 회차로 하루 처리량을 잡으면 실제의 몇 분의 일이다 | — |
| 데이터 출처 화면의 '예약 주기'는 yml 예약값이고, 실제 반영 시각은 화면 위 '기준' 시각이다 — 둘을 섞어 적지 않는다. 화면의 CVE 데이터는 `argus.yml` 이 내보낼 때만 바뀐다(`argus-fast.yml` 은 DB 와 Slack 까지) | 예약을 실제 갱신 주기로 읽는다 | — |
| 빠진 회차의 변경분은 워터마크로 다음 회차가 이어받는다 — 사라지지 않고 늦어질 뿐이다 | — | test_fast_lane |
| bulk-lane · maintenance · 수명주기는 **한 concurrency 그룹(`argus-pipeline`)** 이고, GitHub 은 그룹마다 **기다리는 실행을 하나만** 둔다 — 새 실행이 들어오면 기다리던 실행이 취소된다. maintenance 를 손으로 이어서 돌릴 때는 그 사이 bulk-lane 회차가 한 번 끝나는 것을 보고 누른다 | 앞 maintenance 가 끝나기 전에 다음 것을 누르면 기다리던 bulk-lane 회차가 취소되고, maintenance(번역 등)는 화면을 배포하지 않아 화면 데이터가 그대로 멈춘다 | — |
| 번역 예산은 **남은 시간과 남은 RPD · TPM** 으로 잡는다(`main._translation_budget` — `translation_minutes` · `translation_daily_reserve` · `translation_batch_size`) | 회차당 고정 건수면 한도가 남아도 멈추고, 병목이 시간이 아니라 고정값 하나가 된다 | — |
| 폴백 단은 **각자 별도 한도**다 — 단별로 계산해 가장 여유 있는 쪽을 쓴다 | 단을 돌며 `min` 을 누적하면 1단이 소진된 순간 2단이 멀쩡해도 예산이 0 이 된다 | — |
| 분석 모델도 **TPM 을 센다** — `analyzer` 가 `record_call` 에 토큰 수를 넘긴다 | 분석 호출이 분당 토큰 한도에 잡히지 않는다 | — |
| 한도 카운터는 **시간별 버킷 24시간 롤링**이다 | 지나간 버킷이 지워지는 것이 곧 한도 리셋이다. 자정 기준으로 세면 리셋 시점을 알 수 없다 | — |
| 한도 상태(RPD)는 실행 사이에 **이월**된다(`pipeline_state` 에 저장) | 회차마다 0 에서 시작하면 하루 한도를 몇 배로 넘긴다 | — |
| 한 회차가 번호 순서 표를 **한 바퀴 넘게** 돌지 않는다 | 영문 백로그가 비었는데 예산이 남았다고 시간 예산이 다할 때까지 같은 표를 다시 읽는다 | — |

모델 한도(RPM · TPM · RPD)는 `src/rate_limiter.py` 에 모델 키별로 둔다(키는 `config.ANALYSIS_MODELS` · `TRANSLATION_MODELS`).
프리티어에는 일일 토큰 한도가 없는 것으로 보고 추적하지 않는다.

---

## 2. 판정 (`risk.py`)

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **판정이 읽는 키와 수집이 쓰는 키가 같아야 한다**(예: SSVC 는 평탄한 `ssvc_exploitation`) | 화면은 폴백으로 가려 주므로 눈으로는 안 보이고 트리거가 통째로 죽는다 — 트리거별 발화 수를 세는 것이 유일한 검출 수단이다 | test_tier |
| **CVSS 는 단독으로 어떤 알림도 만들지 않는다** | CNA · CISA ADP 가 9.8 을 일괄 부여하고 대다수는 악용 근거가 없다 — 알림이 열 배로 는다 | — |
| EPSS 는 절대 점수가 아니라 **백분위**로 본다(알림 p99 · 관찰 p95, 백분위가 없을 때만 점수 기준) | 점수는 모델 갱신 때 의미가 달라진다. 신규 CVE 는 EPSS 가 낮게 시작해 p95 는 신규분에서 거의 안 걸리고 옛 CVE 가 대량으로 걸린다 | — |
| `fired_triggers` 는 **누적**한다(합집합, `risk.merge_fired`). 줄이지 않는다 | 신호가 되돌아왔다 다시 켜질 때 재알림이 나간다 | test_tier |
| 티어를 직접 계산하지 않는다 — 트리거를 모으고 최고 등급을 유도한다 | 알림 억제와 알림 사유를 따로 만들어야 한다 | test_tier |
| T0(관측된 악용)는 실제 악용 보고 — CISA KEV · VulnCheck KEV · SSVC active — 만. Metasploit 모듈은 **T1(악용 임박)** | 공격 코드 공개를 악용 관측으로 부른다. T0 · T1 모두 즉시 알림이라 알림 시점은 같다 | test_tier |
| 내보내기는 저장 등급을 **발화 이력을 지금 규칙으로 읽은 등급보다 높게 부르지 않는다**(`export_dashboard_data._tier_of`). 알림 트리거만 보고, 저장 등급보다 높이지 않고, 알린 등급보다 낮추지 않는다 | 규칙이 트리거를 내리면 다시 처리되지 않은 행에 옛 등급이 남는다 | test_tier |
| SSVC 의 자동화(`automatable=yes`)와 완전 장악(`technical_impact=total`)은 **둘 다일 때만** 트리거(`ssvc_high`, T2) | 하나만 쓰면 추적 물량이 열 배가 된다 | — |
| 새 알림 트리거를 켤 때는 `pipeline.process(..., silent=True)` 로 **발화 이력을 먼저 채운다**(`seed_turso.py` · `backfill_exploited.py` 방식). 새로 켜는 트리거만 덮는다 | 저장된 행이 '처음 보는 신호'가 되어 Slack 이 쏟아진다. 다른 트리거까지 덮으면 나가야 할 알림을 막는다 | — |
| **KEV 새 등재**(`risk.KEV_TRIGGERS` — CISA KEV · VulnCheck KEV 트리거가 이번에 처음 켜진 알림)는 묶지 않고 늘 하나씩 보낸다 — CVE 가 오래됐어도, 다른 출처의 대량 변경과 같은 회차여도. 이미 KEV 로 알린 CVE 에 다른 신호가 새로 붙은 알림은 묶음 규칙(§4)을 따른다 | 실제 악용 확인 알림이 묶음 한 줄로 묻힌다 | test_alert_bundle |
| 메모리 손상 CWE(122 · 787 · 416 등)는 `WEAPONIZABLE_CWE` 에 넣지 않고, CWE-288(대체 경로 인증 우회)은 넣는다 | 메모리 손상은 패치 화요일 · 브라우저(UI:R) 건으로 T2 만 늘고 KEV 비율이 낮다 | test_signal_snapshot |
| `WEAPONIZABLE_CWE` 는 **번호가 정확히 같은 것만** 맞춘다(하위 CWE 를 따라가지 않는다). 하위 번호를 넣을 때는 비율과 물량을 따로 잰다 | 물량을 재지 않고 넓히면 T2 가 는다 | — |

---

## 3. 소스측 대조 (`signal_snapshot.py`)

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **수신 실패를 빈 집합으로 저장하지 않는다**(로더는 `None` → 그 소스를 건너뜀) | 다음 실행에서 전량이 '신규'로 보여 알림 폭풍 | — |
| 저장하는 집합은 `기존 ∪ 이번에 처리한 것` — upstream 그대로가 아니다 | KEV 재등재 · 템플릿 이름 변경 때 재알림 | — |
| `commit()` 은 **실제로 처리를 마친 것만** 더한다 | 처리 실패분이 사라진다 | — |
| digest 를 먼저 비교하고 다를 때만 집합을 읽는다 | 매 회차 전체 집합을 읽는다(Turso 는 읽은 행 수로 센다, §11) | — |
| **최초 기록**(`stored_digest is None`)이면 전량을 '이미 아는 것'으로 저장하고 처리하지 않는다. 그때 이미 KEV 였던 CVE 는 `src/backfill_exploited.py` 로 소급한다 | 첫 실행 알림 폭풍 | — |
| 소급은 `pipeline.process(silent=True)` — Slack 을 보내지 않고 **`last_alert_at` 도 남기지 않는다**. `fired_triggers` 는 기록해 다음 실행에서 재알림이 없다 | `last_alert_at` 을 남기면 리포트 보강(`get_missing_report_candidates`, KEV 먼저)이 그 행들로 GitHub Issue 를 대량으로 만든다 | — |
| 최초 기록의 예외는 `catch_up` 을 준 소스뿐이다(지금은 PoC). 공개 90일 이내이거나 README 에 날짜가 없는 CVE 중 **추적하지 않는 것**만 '본 것'으로 두지 않고 그 회차부터 판정한다 | 전부 본 것으로 두면 이미 놓친 CVE 가 그대로 남는다. 90일보다 넓히면 오래된 CVE 가 '방금 갱신됨'으로 몰려 올라오고, 추적 중인 것까지 다시 저장하면 갱신 시각만 바뀐다 | test_signal_snapshot |
| 판정 대상이 전부라 '본 것'이 비면 그 회차는 기록만 한다 | 저장된 집합이 비면 다음 회차가 '읽지 못함'으로 영영 건너뛴다 | test_signal_snapshot |
| 재시드(`seed_turso.snapshots_to_seed`)는 `catch_up` 소스의 스냅샷을 기록하지 않고 bulk-lane 첫 회차에 맡긴다. `seed_verify` 는 그 소스의 스냅샷이 없어도 막지 않는다 | 재시드가 전량을 먼저 기록하면 최초 기록의 예외가 건너뛰어진다 | test_signal_snapshot |
| PoC 소스는 상한(`snapshot_cap`)에 걸리면 **최신 CVE 부터** 처리한다(`newest_first`). 다른 소스는 ID 오름차순 그대로 | 오름차순이면 형식이 틀린 옛 ID 부터 집어 최근 CVE 가 몇 시간 늦는다 | test_signal_snapshot |
| 공개 전에 PoC 가 먼저 올라온 CVE 는 이 대조에서 레코드가 없어(404) '본 것'이 된다 — 공개 때 fast-lane 판정이 **이번 시(時)의 PoC 색인**을 써야 한다(§6) | 묵은 색인으로 판정하면 T3 로 지나간다 | test_signal_snapshot |
| 대조 결과(`Diff.pending`)는 상한(`snapshot_cap`)을 적용하기 **전**에 새로 생긴 전체 건수다. 묶음 기준(`config.ALERTS` 의 `bundle_over`)을 넘으면 그 회차의 그 출처 알림은 묶는다(§4) | 출처 쪽의 일괄 변경(2026-11-23 Exploit-DB 2,837건 · 11-25 EPSS 상위 1% 경계 이동 941건)이 CVE 마다 알림이 돼 하루 1,021건까지 나갔다. 상한 뒤 건수로 보면 대량 변경이 회차마다 80건으로만 보인다 | test_signal_snapshot · test_alert_bundle |

---

## 4. 처리 (`pipeline.py` · `notifier.py` · `main.py`)

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| T3 는 DB 에 아무것도 남기지 않는다(이미 추적 중이던 행만 티어 갱신) | 행이 무한정 불어난다 | — |
| `RowCache`: **'조회했는데 없다'와 '조회를 못 했다'를 구분한다** | 조회 실패를 '없음'으로 처리하면 이미 알린 CVE 가 재알림된다 | — |
| 저장 실패는 `failed` 로 남긴다 | 대시보드 미반영 + 다음 실행 중복 알림 | — |
| 저장 형식(`_save`)은 이 한 곳에서만 만든다 | 두 레인의 판정 · 저장이 갈라진다 | — |
| **신호원을 못 받은 회차는 그 키를 만들지 않는다** — `pipeline.carry_forward` 가 판정 직전에 이전 값을 이월한다. 관측된 False 는 덮지 않고 못 관측한 것만 채운다 | 로더가 실패해도 빈 인덱스를 돌려주므로 '없음'으로 읽혀 원래 True 를 덮는다(재현하면 Log4Shell 이 T0 → T3) | — |
| **저장은 이전에 알던 것을 지우지 않는다**(`title_ko` 처럼 `parse_record` 가 만들지 않는 키) | 재처리 때마다 번역이 통째로 지워진다 | — |
| 이번 회차가 CVSS 를 하나도 못 찾았으면 **이전 점수를 지킨다**. 레코드가 실제로 더 낮은 점수를 주면 따른다 | NVD 로 채운 옛 CVE 점수가 다음 fast-lane 에서 0.0 으로 지워진다 | — |
| 수집한 필드와 번역 표시(`ko_tried` · `ko_rule`)는 `STATE_FIELDS` 에 있어야 저장된다 | 빠진 필드는 저장되지 않는다 — 예전 `references` 가 빠져 리포트 보강이 저장된 state 로 다시 만들면 참고 자료가 비었다. 표시가 지워지면 같은 답을 받으려고 또 보낸다 | test_record_dates (`record_updated`) |
| 데드라인에서 남은 구간은 **소비한 개수**로 끊는다 | 결과에 안 담기는 실패 건만큼 인덱스가 밀려, 이미 알린 CVE 가 실패로 기록되고 격리된다 | — |
| 설명에서 만든 제목은 **단어 경계**에서 자른다 | 잘린 낱말이 화면 제목 · 번역 입력이 된다 | — |
| 철회(REJECTED)된 CVE 가 추적 중이면 **상태를 비워 목록에서 내린다**(`retire_rejected`, 행과 알림 이력은 남긴다) | `build_state` 가 PUBLISHED 가 아닌 레코드를 건너뛰어, 철회 전 내용이 보존 기간 동안 화면에 남는다 | test_fast_lane |
| Slack 메시지는 다섯 가지다 — CVE별 즉시 알림 · 회차 끝 **묶음** · 공식 룰 발견 · 탐지 룰 갱신(§6-2) · 실패 경고. **요약은 묶인 알림이 있을 때만**(묶음 알림이 곧 요약이다) — 새 T2 만 생긴 회차 · 모두 하나씩 보낸 회차는 아무것도 보내지 않는다(`notifier.send_digest`) | 'T2 관찰 등록' 요약(평일 하루 약 39번 어림)과 하나씩 보낸 알림을 되풀이하는 요약이 하루 메시지의 절반을 넘었다(실측 2026-12-01) | test_alert_bundle · test_notifier |
| **묶는 경우는 둘** — 출처 하나에서 새로 생긴 것이 `bundle_over` 를 넘으면 그 회차의 그 출처 알림 전부(§3), 한 회차에 하나씩 보낸 알림(KEV 새 등재 제외)이 `bundle_over` 에 닿으면 그다음부터. 같은 CVE 가 한 회차에 두 번 묶이면 한 줄로 합친다. 묶은 알림은 알림 때 AI 분석을 만들지 않는다(리포트 보강이 뒤에, T0 먼저) | 대량 변경 한 번에 CVE 마다 메시지가 나가고, 그 알림마다 분석을 만들어 Gemini 하루 한도를 다 쓴다(2026-11-29 · 30) | test_alert_bundle |
| bulk-lane 은 묶음을 **소스 대조가 끝나자마자** 보낸다(리포트 보강 · 번역보다 먼저) | 회차 끝에 보내면 번역(수십 분)만큼 늦어 '탐지 → Slack 15분'(§10)을 넘긴다 | test_alert_bundle |
| **Slack 전송이 실패하면 발화 이력도 `last_alert_at` 도 남기지 않는다** — 다음 회차가 다시 알린다. 묶음도 같다 — 묶은 알림은 상태만 저장하고, 묶음이 나간 뒤에만 발화 이력 · 알림 시각을 남긴다(`pipeline.flush_digest` · `record_held`) | 전송이 실패해도 재알림 억제가 걸려 그 CVE 는 두 번 다시 알리지 않는다. 웹훅이 바뀌거나 Slack 이 잠깐 죽으면 그 창의 알림이 전부 사라진다 | test_alert_bundle |
| 만든 리포트 URL 은 **알림 성공 여부와 무관하게** 기록하고, 이미 있으면 다시 만들지 않는다 | 실패할 때마다 GitHub Issue 가 새로 생긴다 | — |
| **리포트 본문은 `id` 하나만 있어도 만들어져야 한다** — 없는 값은 폴백 | 알림 시점 상태에는 `title_ko` 가 없다 — KeyError 를 except 가 삼켜 알림이 리포트 링크 없이 나갔다 | — |
| Slack 에 넣는 바깥 글(제목 · 제품 · 룰 본문)은 `notifier.esc` 로 `& < >` 를 바꾸고 `_SECTION_MAX` · `_HEADER_MAX` 로 자른다. 버튼 주소는 `http_url` 을 통과한 것만 쓴다 | Slack 은 한도를 넘거나 주소 꼴이 아닌 값이 하나라도 있으면 메시지 전체를 400 으로 거부한다 | test_notifier |
| Slack 이 4xx(429 제외)로 거부한 메시지는 **다시 보내지 않는다** | 내용이 잘못된 메시지는 몇 번을 보내도 같다. 재시도 대기만 회차 시간을 쓴다 | test_notifier |
| **공식 룰 발견 알림**(`main.check_for_official_rules`)은 탐지 룰이 처음 생겼을 때만 보내고, **보낸 뒤에만** 찾은 룰을 저장한다. 전송이 실패하면 '곧 다시 확인'(`_recheck_soon`)으로만 남겨 다음 확인 때 다시 알린다 | 저장한 뒤에 전송이 실패하면 그 CVE 는 재확인 대상에서 빠져 알림이 끝내 나가지 않는다(2026-11-30 전 동작) | test_official_rules |
| 공식 룰 재확인(`get_rule_recheck_candidates`)은 **룰을 하나도 못 찾은 CVE(`has_official_rules = 0`)만** 7일마다 본다 — nuclei 만 있던 CVE 에 탐지 룰이 생기는 것은 색인 비교(§6-2 `rule_refresh`)가 맡는다. nuclei 점검 템플릿만 찾으면 알림 없이 스냅샷만, 아무것도 없으면 확인 시각만, 원문을 다 못 받거나 조회가 실패하면 '곧 다시 확인'. 시간 예산이 끝나면 남은 CVE 에 손대지 않는다. 룰 색인이 없으면 아무것도 적지 않는다 | 색인 없이 돌거나 손대지 않은 CVE 에 시각을 적으면 7일 쿨다운만 태운다 | test_official_rules |
| Gemini 클라이언트는 **처음 쓸 때 한 번만** 만든다(`main._gemini`, 잠금). `main` 을 들여오기만 해서는 만들지 않는다. 만들다 실패하면 그 묶음은 '기타' 오류로 다음 회차가 다시 보낸다(한도 자리를 쓰지 않는다) | 검사 · 다른 도구가 `main` 을 들여올 때마다 클라이언트가 생긴다 | test_official_rules |
| **번역이 실패하면**(서버 오류 · 한도 · 시간 초과 · 답 형식 깨짐 · 빈 답 · 답에서 빠짐) **아무 표시도 남기지 않는다.** 모델이 답했는데 쓸 수 없을 때만 `ko_tried`(출처 제목) · `ko_rule`(`translation.TITLE_RULE` 판)을 적는다. `generate_korean_summaries_batch` 는 답한 항목만 돌려준다 | 실패를 원문으로 채워 돌려주면 '모델이 영어로 답했다'와 구별되지 않아, 못 보낸 행에 '시도함'이 붙어 다시는 번역되지 않는다 | test_translation |
| **빈 답**(글자가 없는 응답)은 '답 형식 깨짐'과 따로 세고(`en_empty`), 끝난 이유 · 입력 차단 이유 · 안전 차단 · 답 조각 종류 · 토큰 수(입력 · 출력 · 생각)를 경고 한 줄로 남긴다(`main._empty_reply_detail`). 동작은 '답 형식 깨짐'과 같다 — 다음 모델로 넘기지 않고 표시 없이 다음 회차가 다시 보낸다 | 빈 답이 왜 오는지 모르면 처방(출력 한도 · 생각 설정 · 재시도)을 고를 수 없다 — 2026-12-04 운영 bulk-lane 한 회차에서 답을 못 받은 93건 중 66건이 '답 형식 깨짐'으로 세였고 gemma-4-26b 의 0자 답이 보였다 | test_translation |
| 번역 · 요약 요청은 **생각(thinking)을 끈다**(`thinking_level` 'minimal' — `main._thinking_off`). 모델이 이 설정을 거절하면(400 · thinking) 그 실행 동안은 설정 없이 다시 보낸다. **AI 분석(`analyzer`)은 생각 설정을 건드리지 않는다** | 켜 두면 생각이 출력 한도를 다 써서 답 글자가 없다 — 2026-12 운영 한 회차에서 답 없음 52건 중 34건이 빈 답(끝난 이유 MAX_TOKENS · 생각 3,069 / 한도 3,072). 번역 · 두 줄 요약은 생각이 필요 없다 | test_translation |
| bulk-lane 이 최상위에서 실패하면 **실패로 끝낸다**(Slack 경고 뒤 다시 던짐). export · 배포는 `if: always()` 라 이어서 돈다 | 예외를 삼키면 실행이 초록으로 끝나 Actions 목록에서 실패가 보이지 않는다 | — |
| 지표를 못 받았으면 화면 · 리포트에 **`unknown`** 이라 쓴다 — 0% 나 No 가 아니다. 실제로 관측된 0 은 그대로 0 | 리포트가 `EPSS 0.00%` · `KEV No` 로 위험을 낮춰 부른다 | — |

### 4-1. AI 분석 (`analyzer.py` · `analysis_check.py` · `report.py`)

화면의 네 칸(근본 원인 · 공격 시나리오 · 비즈니스 영향 · 대응 방안)은 그대로다. 10차(결정 기록 2026-12-08)에서 근거를 넣고, 저장하기 전에 검증하고,
근거가 바뀌면 다시 만든다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| 지시문에는 **DB 에 이미 있는 근거를 모두** 넣는다(`analyzer.facts_of`) — 원문 설명 · CWE 번호와 공식 이름 · CVSS 점수와 벡터 · 영향 제품(25줄까지, 한 줄의 버전 글은 300자 안팎에서 항목 경계로 자르고 남은 수를 적는다) · 수정 버전(패키지 사전, 패키지 8개 · 패키지마다 서로 다른 버전 6개까지 — 같은 버전을 준 배포판은 한 줄로 묶는다) · 참고 링크 5개 · 악용 근거(CISA KEV 기한 · 랜섬웨어 · VulnCheck KEV · SSVC active) · SSVC 세 값 · EPSS · 무기화(Metasploit 모듈 3개 · Exploit-DB · nuclei 심각도 · PoC 수) · 찾은 공개 탐지 룰(엔진 · 이름 · SID, 본문은 넘기지 않는다). 없는 묶음은 'none' 으로 적는다 | 모델이 KEV 인지 · 고친 버전이 무엇인지 몰라 KEV 행 분석의 54% 가 악용을 말하지 않았고, 데이터에 없는 버전을 지어냈다(실측 2026-12-08). 배포판을 앞에서부터 자르면 같은 버전만 되풀이되고 더 새 수정판이 빠진다(CVE-2021-41773: Alpine 2.4.50-r0 만 네 번, openSUSE 2.4.51 빠짐). 시스코 IOS 처럼 버전 수백 개를 나열한 줄은 4만 자였다 | test_analysis |
| **공개 탐지 룰 검색은 분석 앞에서** 한다(`report.make_analysis`) — 찾은 룰을 근거로 넘긴다. 분석을 못 만들면 룰 결과도 저장하지 않는다(예전과 같다) | 룰을 찾고도 대응 방안에 '탐지' 항목을 쓸 수 없다 | test_analysis |
| 공격 단계는 **모델이 칸으로 낸다**(`attack_steps`: 전술 · 기법 번호 · 이름 · 설명 · 추정 여부, 1~4단계 — '3단계 이상' 강제는 없앴다). 시나리오 글은 코드가 화면이 보여 주던 모양 그대로 엮는다(`analysis_check.compose_scenario`) | 글로 받으면 단계 이름 · 기법을 검증할 수 없다. 3단계를 강제하면 마지막 '영향' 칸을 아무 기법으로 채웠다(영향에 T1068 834번) | test_analysis |
| 기법 번호는 **MITRE ATT&CK 표**(`data/attack_techniques.json`)로 검증한다 — 없는 번호 · 대체 없이 폐기된 번호는 지우고, 대체된 번호는 대체 번호로 바꾸며, **단계 전술과 기법의 전술이 어긋나면 그 기법 번호만 지운다**(단계 설명은 남긴다). 전술 이름을 모르면 번호를 지운다. 이름은 늘 표의 공식 이름(하위 기법은 '상위: 하위')이다. 표를 읽지 못하면 분석을 만들지 않는다 — 리포트 보강 · 다시 만들기는 통째로 건너뛰고 다시 만들기 실패 횟수를 적지 않는다(CVE 탓이 아니다) | 검증 없이 두면 없는 번호 · 폐기 번호 · 다른 전술의 기법이 화면에 그대로 나간다(전술 어긋남이 단계의 13~17%) | test_analysis |
| 대응 방안 중 **입력 근거에 없는 버전 숫자**(점이 둘 이상 · 'v' 로 시작 · 버전 말과 붙은 것, 링크 안 숫자 · 퍼센트 · CVSS/EPSS 점수는 보지 않는다)가 든 항목은 뺀다. 버전대 '3.3.x' 는 그 판이 있으면, 범위 '1.0~1.5' 는 양 끝이 있으면 있는 것으로 본다. '8.1' 은 '8.1.3' 안에 있는 것으로 치지 않는다. 최대 5개 | 모델이 수정 버전을 추정해 적는다 — Exchange `15.02.1118.037` 을 `15.01…` 로, `12.6.0.*` 을 `2.6.0.*` 로 잘못 옮긴 것도 있었다(실측 2026-12-08) | test_analysis |
| **실제 악용 근거(CISA KEV · VulnCheck KEV · SSVC active)가 있을 때만** 시나리오 첫 줄에 '**실제 악용**' 줄을 둔다. 모델이 비워 내면 근거로 채우고, 근거가 없는데 모델이 쓴 악용 주장은 버린다. 무기화(Metasploit · Exploit-DB · nuclei · PoC)는 악용 확인이 아니다 | 악용 근거가 없는 CVE 에 '실제 공격 중'이 적힌다 · 근거가 있는 CVE 에 악용 말이 없다 | test_analysis |
| 분석에는 **규칙 판(`rule`, `analysis_check.ANALYSIS_RULE`)과 만들 때 켜져 있던 근거 트리거(`basis`)**를 함께 둔다. 근거 트리거는 KEV · KEV 랜섬웨어 · VulnCheck KEV · SSVC active · Metasploit · nuclei · Exploit-DB 다(EPSS · PoC 는 넣지 않는다). export 는 네 칸만 내보낸다 | 어떤 근거로 만든 분석인지 몰라 다시 만들 때를 정할 수 없다 | test_analysis |
| 저장할 때(`pipeline._save`) 근거 트리거가 `basis` 밖에서 켜져 있으면(예전 분석은 새로 켜진 트리거로 본다) 분석에 **`stale`** 을 단다 — 묶음 알림이든 하나씩 보낸 알림이든 같다. 리포트 보강이 저장하기 직전에 상태를 다시 읽어, 분석하는 사이 근거가 생겼으면 그 분석에도 `stale` 을 단다 | KEV 새 등재 · 무기화가 생겨도 분석은 처음 만든 그대로였다 | test_analysis |
| 리포트 보강 순서는 **분석 없음(`backfill_reports`) → 근거 바뀜 → 예전 판**(`refresh_reports`, 그 안에서 KEV → T0 → T1). 다시 만들기는 회차당 `analysis_refresh_per_run`(20)건까지, 두 분석 모델의 하루 한도 남은 회수가 `analysis_refresh_reserve`(300)보다 많을 때 그 차이만큼만 — 새 알림 몫을 먼저 남긴다. bulk-lane 에서만 돈다 | 다시 만들기가 새 알림의 분석 한도를 다 쓴다 · 번역 시간을 뺏는다 | test_analysis |
| 다시 만들지 못한 분석은 실패 횟수(`refresh_failed`)를 적고 **3번이면 줄에서 뺀다**(`turso_schema.REFRESH_TRIES`). 근거 트리거가 새로 켜지면 횟수를 지우고 다시 줄에 선다. 한 회차에 잇달아 3건 실패하면 그 회차는 멈춘다(모델 · 한도 문제로 본다) | 늘 실패하는 행이 줄 맨 앞(근거 바뀜 · KEV)을 막아 다시 만들기가 멈춘다 | test_analysis |

ATT&CK 표는 MITRE ATT&CK Enterprise STIX 에서 `src/update_attack.py` 가 만든다 — 기법(하위 기법 포함)의 공식 영문 이름 · 전술,
대체된 번호의 대체 번호, 대체 없이 폐기된 번호만 옮긴다(설명 · 탐지 · 완화 · 그룹은 싣지 않는다). ATT&CK 은 한 해에 두 번쯤 새 판이
나온다 — 예약하지 않고 손으로 `python src/update_attack.py` 로 다시 만든다(살아 있는 기법이 500개 · 전술이 12개보다 적으면 잘린 파일로
보고 쓰지 않는다, 기존 파일은 그대로). 전술의 한국어 이름은 Argus 가 붙인 이름이다(`analysis_check.TACTIC_KO`). 20.1 판에는
Defense Evasion 이 없다 — Stealth(TA0005) · Defense Impairment(TA0112)로 나뉘었고, 옛 이름은 둘 다로 읽는다. 라이선스는 §9.

---

## 5. 저장 (`src/store/`)

저장소는 인터페이스(`store/base.py`) 뒤에 있고 구현은 Turso(libSQL) 하나다(`store/turso_store.py`, `ARGUS_STORE` 로 고른다).

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **조회 실패를 '없음'으로 둔갑시키지 않는다** — 실패는 `StoreError` 로 올리고, 빈 결과만 빈 값으로 돌려준다 | 스냅샷이 통째로 덮이거나(알림 폭풍) 재부트스트랩된다(알림 삼킴) — 예전 Supabase 구현이 예외를 삼켜 `set()` · `None` · `0` 을 돌려줬다 | — |
| 조회 실패로 끊긴 페이징은 **부분 결과를 돌려주지 않고 예외를 올린다** | 백필이 부분 결과를 전량으로 믿고 "손볼 행 없음 → 정상 종료" 하거나 축소된 인덱스를 덮어쓴다 | — |
| **offset 페이징은 안 바뀌는 `id` 순으로 한다**(`retention_rows` 의 offset 쪽). `updated_at` 순(`oldest_first`)은 offset 없이 한 번만 읽는다. 번역 ②(`get_translation_backfill_candidates`)는 offset 이 아니라 마지막으로 본 CVE 번호 뒤부터(`id > ?`) 꺼낸다 | `updated_at` 순 + offset 은 fast-lane 이 쓰는 동안 행이 페이지 경계를 넘나들어 건너뛰고 중복된다 — 순회가 영영 수렴하지 않는다 | test_store_patch (offset) · test_translation |
| 삭제 · 비우기 쿼리에는 **명시적 `LIMIT`** 이 있어야 한다 | SQLite 에는 PostgREST 의 1,000행 캡이 없어 전체 집합이 한 번에 대상이 된다 | — |
| 보존 정책의 삭제 여부는 SQL 이 아니라 파이썬(`_is_alerting_row`)이 정한다 — 저장 등급과 다시 계산한 등급 중 **더 위험한 쪽**을 쓴다 | `tier` 컬럼만 보면 저장은 T2 인데 다시 계산하면 T0 인 행 — 실제 악용 중인 CVE — 이 지워진다 | test_tier |
| 보존 정책은 **알림 등급(T0 · T1) 행을 지우지 않는다** | 소급 채운 행은 `last_alert_at` 이 비어 '관찰 만료'로 오인된다. 레코드가 안 바뀌는 옛 KEV 는 90일이면 그대로 사라진다 | test_tier |
| 보존 정책은 기준일보다 오래된 행을 **쪽 단위로 끝까지** 본다(`_retire`, 남기는 행 수만큼 건너뜀) | 남기는 행(악용 중)이 첫 쪽을 다 채우면 뒤의 행이 영영 정리되지 않는다 | test_export_facts |
| 행수 상한은 **추적 행** 기준이고, 대시보드 구간(90일) 안은 지우지 않는다 | 전체 행 기준이면 상태가 비워진 옛 행이 상한을 먼저 채우고, 오래된 순 삭제가 살아 있는 추적 행(KEV)까지 먹는다 | — |
| 백필(리포트 · 벤더 · CVSS · 레코드 시각 · 번역)은 상태를 통째로 다시 쓰지 않고 **자기가 만든 키만** 바꾼다(`patch_states`, `json_set`) | 읽고 → 오래 걸리는 조회를 하고 → 통째로 쓰면 그 사이 fast-lane 이 저장한 발화 이력 · 등급 · KEV 가 옛 값으로 되돌아가 같은 알림이 다시 나간다 | test_store_patch |
| 전량 export 요청 표시는 **파일을 다 쓴 뒤에** 지운다(`has_full_export_flag` → `clear_full_export_flag`) | 시작할 때 지우면 export 가 도중에 죽었을 때 백필 결과가 화면에 반영되지 않는다 | test_store_patch · test_export_facts |

---


## 6. 화면 (`export_dashboard_data.py`, `docs/js/`)

### 6-1. 내보내기 · 데이터 파일

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **없는 티어를 특정 값으로 단정하지 않는다** — 행의 신호에서 `risk.evaluate` 로 유도한다. 저장값과 유도값이 어긋나면 더 위험한 쪽(저장값은 §2 의 상한을 넘지 않는다) | `or "T2"` 때문에 CISA KEV CVE 가 '관찰'로 표시됐다. 화면이 위험을 낮춰 부른다 | test_tier |
| export 는 **증분**(`updated_at` 기준, `export_rows`)이다. 전량은 요청 표시(§5)가 있을 때만 | 전량을 매 회차 읽으면 DB 읽기량이 회차마다 전체 행 수만큼 든다(Turso 는 읽은 행 수로 센다, §11) | — |
| **증분 병합은 DB 의 id 집합과 회원 자격을 맞춘다**(`live_ids`). id 목록 조회 실패(`None`)는 '전부 사라짐'이 아니다 | 병합은 `배포본 ∪ 신규`라 DB 에서 사라진 행을 못 지워 '추적 중 CVE'가 오르내린다. 실패를 빈 목록으로 읽으면 대시보드가 통째로 비워진다 | test_export_facts |
| 저장소에 연결하지 못하면 export 는 **아무 파일도 쓰지 않고 실패로 끝난다** | 빈 `cves.json` · `stats.json` 을 쓰면 배포 단계가 이번 실행 생성분으로 보고 대시보드를 비운다. 쓰지 않으면 직전 배포본을 이어받는다 | — |
| 증분 export 인데 배포된 `cve-products.json` 을 읽지 못하면 **전량 export 로 바꾼다** | 직전 인덱스 없이 병합하면 이번에 바뀌지 않은 CVE 의 제품이 표에 실린 몇 개로 줄어든 채 굳는다 | — |
| **영향 제품은 자르지 않는다** — 전량을 `cve-products.json`(사전 압축)에 싣고 검색 · 상세 · 드롭다운이 그걸 본다. 통계의 제품 · 벤더 순위도 **영향 제품 전체**로 센다(`export_stats(…, affected)`) | '내가 쓰는 제품이 영향받나'를 검색으로 확인할 수 없다. 표에 실린 것만 세면 순위 건수와 눌렀을 때 목록 건수가 다르다 | test_export_facts |
| 제품명이 없는 KEV 는 **CISA 의 vendorProject / product 로 메운다** | 옛 레코드는 affected 블록이 없어 'n/a' 다 — 하필 악용 중인 것들이라 제품으로 못 찾는다 | test_export_facts |
| **내보낼 때 EPSS 점수 · 백분위를 전량 파일로 다시 채운다**(`refresh_epss`). 파일을 못 받거나 잘렸으면 DB 값 그대로, 파일에 없는 CVE 는 0 으로 만들지 않는다. 알림 판정에 쓰는 DB 값은 건드리지 않는다 | DB 의 점수는 그 CVE 를 다시 처리할 때(그리고 상위 5% 일 때)만 바뀌어 화면 값이 묵는다 | test_export_facts |
| `rules` 는 실제로 룰이 있는 행에만 싣는다(`rules_snapshot` 은 빈 껍데기라도 참) | 빈 껍데기가 대부분이라 파일만 커진다 | — |
| 화면이 받는 파일은 들여쓰기 없이 쓴다(`pages.write_json`). 저장소에 커밋하는 수명주기 파일은 줄 단위 차이를 보려고 그대로 | 받는 양이 는다 | — |

### 6-2. 탐지 룰

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **export 는 `rule_manager` 가 내는 룰 종류를 다 싣는다**(`sigma` · `nuclei` · `splunk` · `yara` · `network`) | 일부만 실으면 nuclei 템플릿 · Splunk ESCU 가 대시보드에서만 조용히 사라진다 | — |
| 탐지 룰은 Sigma · Snort · Suricata · Splunk · YARA 다. nuclei 는 대상에 요청을 보내는 **점검 템플릿**이라 탐지 룰로 세지 않는다(`rule_refresh.DETECTION_KEYS` · 화면 `PUBLIC_DETECTION`) — 함께 싣되 '점검 템플릿'으로 적는다 | 점검 템플릿만 있는 CVE 가 탐지 룰이 있는 것으로 보인다 | test_rule_refresh · context.test |
| **대상에 요청을 보내는 룰은 본문을 싣지 않는다**(`rule_license.LINK_ONLY_ENGINES`) — 저장 단계와 export 단계 양쪽에서 막는다 | nuclei 템플릿은 즉시 실행 가능한 요청 경로를 담는다(Exploit-DB 를 '링크만'으로 정한 것과 같은 선) | test_rule_license |
| **라이선스를 확인하지 못한 룰도 본문을 싣지 않는다**(`rule_license.terms` 의 `link_only`). 색인 · 스냅샷은 원문을 받지 않고, export 는 이월된 행의 본문까지 뺀다(`normalize_rules`) | 라이선스가 없으면 재배포 허락이 없다. 배포본 `cves.json` 은 누구나 받을 수 있어 화면에서만 숨기면 안 된다 | test_rule_license |
| **재게시하는 룰에는 원 저자 · 라이선스를 함께 싣는다** — 라이선스(전문 링크) · 저작권 문구 · 작성자 · 룰 원문 링크. 색인에 author 가 없으면 본문에서 뽑는다 | DRL 1.1 · BSD · MIT · Apache-2.0 · GPL 의 표기 의무를 어긴다 | test_rule_license · context.test |
| **탐지 룰 인덱스를 못 받은 회차는 `has_official_rules` · `rules_snapshot` 을 쓰지 않는다**(`rule_manager.index_ok()`). 룰 재확인도 건너뛴다 | 로더가 실패해도 `{}` 를 돌려주므로 '룰 없음'으로 기록돼 확인해 둔 룰이 지워진다. 재확인은 7일 쿨다운만 태운다 | test_official_rules |
| **룰 인덱스 생성이 부분 실패하면 실패한 엔진만 직전 배포본에서 이월한다**(`build_rule_index.carry_missing`). 전부 실패하거나 이월할 직전본이 없으면 덮어쓰지 않고 끝낸다 | 엔진 하나만 403 이어도 그 엔진이 빠진 인덱스가 배포돼 해당 CVE 가 '룰 없음'으로 기록된다 | — |
| **룰 본문에서 CVE 는 출처가 적는 방식으로 찾는다** — `CVE-YYYY-N` 에 더해 Snort · Suricata `reference:cve,YYYY-N`, Sigma 태그 `cve.YYYY-N`, YARA 룰 이름 `CVE_YYYY_N`(`build_rule_index.cves_in`). 주석 처리된(기본으로 꺼진) 룰은 싣지 않는다 | `CVE-` 문자열만 찾으면 메시지에 CVE 번호가 없는 룰을 통째로 놓친다. 꺼진 룰을 넣으면 제조사가 끈 룰이 실린다 | test_rule_license |
| **매시 재확인은 대시보드 CVE 의 룰 스냅샷을 지금 색인과 직접 견준다**(`rule_refresh`, `rule_manager.missing`) — 지금 색인으로 다시 찾으면 들어올 룰이 스냅샷에 없거나, **같은 룰의 판이 바뀌었으면**(Snort · Suricata 본문의 rev, Sigma modified · Splunk version 은 색인이 적은 `ver`) 이미 룰이 있어도 다시 본다. 같은 색인으로는 CVE 마다 한 번만(마지막으로 본 시각과 색인의 `generated_at`, 만든 뒤 1시간 안에 본 것은 한 번 더) | 룰이 하나라도 있으면 새 룰이 색인에 들어와도 화면에 나오지 않는다. 목록으로 넘기는 방식은 다 보기 전에 색인을 다시 만들면 남은 CVE 를 잃는다. 판을 보지 않으면 화면에 옛 판이 남는다(2026-12-01 운영 42건) | test_rule_refresh |
| 재확인 대상은 저장된 스냅샷의 **탐지 룰**로 가른다(`rule_refresh.has_detection` · `found_kind`) — 탐지 룰이 없던 CVE 는 알림 예산(`max_rule_recheck`) 안에서 KEV · CVSS · EPSS 순으로 먼저 보고 '공식 룰 발견'을 보낸다(§4). 이미 있던 CVE 는 `max_rule_refresh` 씩 스냅샷을 바꾸고, 룰이 새 판이 됐거나 새 룰이 붙었으면 **'탐지 룰 갱신'**을 보낸다(아래). DB 의 `has_official_rules` 는 무엇이든(nuclei 포함) 찾았다는 뜻 그대로다 | `has_official_rules` 로 가르면 nuclei 만 있던 CVE 에 Snort 룰이 생겨도 '발견' 알림 없이 바뀐다 | test_rule_refresh |
| **탐지 룰 갱신 알림**(`rule_refresh.changes` · `refresh_known`) — CVE 하나에 한 통, 한 회차에 `bundle_over` 를 넘으면 한 통. **알림이 나간 CVE 만 새 스냅샷을 저장**하고 실패하면 '곧 다시 확인'. 갱신 알림을 처음 켠 회차의 색인까지(pipeline_state `rule_update_baseline`, `main._rule_updates_on`)는 알리지 않고 화면만 맞춘다 | 켜자마자 그동안 쌓인 차이(2026-12-01 운영 42건)가 한꺼번에 알림이 된다. 저장한 뒤 전송이 실패하면 다시 알리지 않는다 | test_rule_refresh · test_official_rules |
| 같은 룰인지는 `rule_refresh.ident`(네트워크: 출처 · SID, Sigma · Splunk: 링크, YARA: 커밋 · 줄 범위를 뺀 파일 경로)로, 바뀌었는지는 **본문**으로 본다. ET Open 의 세 판(Snort 2.9 · Suricata 5 · Suricata 7)은 SID 로 한 줄에 묶고, 탐지 조건이 바뀌었는지(메타데이터 · rev · 설명을 뺀 본문)를 함께 적는다 | YARA Forge 는 원 저장소에 새 커밋이 생기면 내용이 같아도 링크를 옮긴다(색인 YARA 130건이 원 저장소 12곳의 최신 커밋을 가리킨다) — 링크로 보면 갱신이 아닌 것을 알린다 | test_rule_refresh |
| '새 룰'은 만든 날 · 고친 날 가운데 늦은 것이 색인보다 `rule_refresh.RECENT_DAYS` 일 넘게 앞이면 알리지 않는다(스냅샷은 바꾼다). 본문이 없는 룰(링크만 싣는 YARA) · nuclei 점검 템플릿 · 사라진 룰은 알리지 않는다 | 색인은 엔진마다 몇 건까지라(대시보드 탐지 룰 CVE 1,510건 중 179~203건이 상한에 닿음) 파일 순서가 바뀌면 예전부터 있던 룰이 화면에 들어온다 — 새 룰이 아니다 | test_rule_refresh |
| **네트워크 룰은 색인에 있는 것을 다 싣고 엔진별로 묶는다**(색인이 엔진마다 몇 건까지 담는다, `rule_manager._choose` — 스냅샷을 만들 때와 재확인에서 견줄 때 같은 것을 쓴다) | 앞에서부터 몇 건만 고르면 같은 엔진의 룰이 자리를 채워 다른 엔진이 화면에서 빠진다 | test_rule_license |
| 룰 원문은 링크의 **줄 범위(`#L2-L31`)만** 싣는다(`rule_manager._cut`). 본문이 범위보다 긴 옛 스냅샷은 다시 받는다(`_overrun`) | YARA 는 한 파일에 여러 룰이 든다 — 범위가 뒤쪽인 룰에 다른 룰의 본문이 나온다 | test_rule_refresh |
| 주간 리포트의 '공개 탐지 룰 확보'는 탐지 룰 엔진이 있는 CVE 만 센다(화면 `has:detection` 과 같은 기준). 첫 줄은 "이번 주에 알렸거나 갱신된 추적 CVE"이고 이번 주 공개분은 따로 센다 | `date` 는 처음 추적한 날이 아니라 마지막 알림 · CVE 레코드 갱신 시각이라 "신규"로 세면 갱신된 옛 CVE 까지 들어간다 | test_rule_refresh |

### 6-3. PoC 색인 · 별칭

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| 받은 원본은 캐시에 먼저 저장하므로, **읽지 못한 캐시는 지운다**(`cache_drop`). Actions 캐시 키는 시간 단위 | 오류 페이지가 캐시 수명 동안 남아 색인이 빈다. 날짜 키로는 그날 첫 실행분만 저장돼 수명이 짧은 KEV · EPSS 를 매 실행 다시 받는다 | — |
| PoC 색인은 **이번 UTC 시(時)에 받은 것만** 쓴다(`cache_get(since=this_hour_start())`) — 시간 단위 캐시 키와 함께여야 한다 | 하루 묵은 색인으로 판정하면 공개 전에 올라온 PoC 를 놓친다(§3). 수명만 1시간이면 시의 첫 회차가 받지 않고 넘어가 나머지 회차가 매번 다시 받는다 | test_signal_snapshot |
| PoC README 는 모든 `### ` 제목을 블록 경계로 보고, CVE 형식인 제목만 색인한다 | 번호가 틀린 제목을 경계로 안 보면 그 아래 링크가 바로 앞 CVE 에 붙는다 | test_signal_snapshot |
| **별칭**(PHP2Shell · Java4Shell · NGINX2Root 등)은 PoC 저장소 이름에서 **서로 다른 주인 3명 이상**이 같은 '○○2Shell · ○○4Shell · ○○2Root · ○○4Root' 이름을 쓴 것만(최대 3개, 많이 쓴 순). nuclei 템플릿 이름 · Metasploit 모듈 경로의 이름은 그 행에 템플릿 · 모듈이 있으면 한 건으로 인정한다 | 한두 명이 엉뚱한 CVE 에 붙인 이름이 섞인다. CVE 레코드에는 이런 이름이 없어 출처는 저장소 · 템플릿 이름뿐이다 | test_signal_snapshot |
| 별칭의 앞부분은 글자로 시작하고 **글자로 끝나야** 한다(`Log4ShellScanner` 는 잡고 `log4shells` 는 다른 낱말) | Metasploit 페이로드 이름 `aarch64shell` · `x64shell` 이 '4shell' 별칭으로 읽힌다 | test_signal_snapshot |
| 별칭 표기는 **색인 전체에서** 대문자가 섞인 표기 중 가장 많이 쓴 것(없으면 첫 글자만 대문자) | 같은 이름이 CVE 마다 WP2Shell · Wp2Shell 로 갈린다 | test_signal_snapshot |
| 별칭 · 공개 PoC 저장소 수(`nicknames` · `poc_count`)는 **export 때마다 모든 행**(이어받은 행 포함)을 그때의 PoC 색인으로 다시 채운다. 등급은 바꾸지 않고, 색인을 못 읽으면 직전 값을 둔다. 판정에는 쓰지 않는다(화제 정도) | 판정 때 저장하면 이름이 나중에 붙어도 레코드가 다시 바뀔 때까지 안 보인다 | test_export_facts |
| 판정 때 PoC 가 없던 행(`has_poc` 거짓)에는 PoC 수와 PoC 저장소 이름에서 온 별칭을 싣지 않는다 | 상세의 'PoC-in-GitHub 없음'과 어긋난다 | test_export_facts |
| **숫자 없는 별칭**(Zerologon · PrintNightmare · Rapid Reset 등)은 숫자 꼴 별칭이 없고 PoC 가 있던 행에만 **하나** 싣는다 — 저장소 이름을 낱말로 나눠(CVE 번호 · 'exploit · poc · scanner' 같은 흔한 말에서 끊고, 대문자로 이어 쓴 이름은 한 덩어리) 한 CVE 에서 **주인 5명 이상**이 쓰고 색인 전체에서 **3개 CVE 이하**의 저장소 이름에만 나오는 낱말 중 주인이 가장 많은 것 | 흔한 말 · 여러 CVE 에 걸친 제품 이름이 별칭이 된다(별칭은 한 CVE 에 몰린다) | test_signal_snapshot · test_export_facts |
| 숫자 없는 별칭에서 그 CVE 의 **제목 · 설명 · 제품 이름(원문 · 표에서 자르기 전 제품 포함)에 있는 낱말은 뺀다** — 글의 낱말 안에 든 것('telnet' ⊂ telnetd)과 조각이 모두 글에 있는 이름('DVR Credentials')도 | 제품 · 기능 이름이 별칭이 된다 | test_signal_snapshot |
| 단 **원문에만 있고 원문이 별칭으로 적은 이름**은 화면 글과 제품 이름에 없으면 싣는다 — 'known as · aka · dubbed · nicknamed' 바로 뒤 낱말 1~3개(괄호 안의 aka 는 빼고), 또는 원문 제목 '제품: 이름 - 설명' 의 이름(글자 · 숫자로만 된 한 낱말) | 번역한 화면 글에서 이름이 빠진다(PrintNightmare · regreSSHion). 괄호 안 aka 는 파일 · 제품의 다른 이름이고, 'called · named' 는 일반 문장에도 쓴다 | test_signal_snapshot |
| 숫자 없는 별칭의 주인은 **로그인의 첫 조각**으로 센다(TAVARDT-Brasil · TAVARDT-Portugal 은 한 주인) | 한 곳이 나라별 계정으로 같은 이름을 올려 진짜 별칭을 이긴다 | test_signal_snapshot |
| 고른 낱말을 쓴 주인의 **절반 이상**이 바로 옆에 같은 낱말을 붙였으면 두 낱말 이름(Looney Tunables), 바로 뒤에 같은 한 자리 숫자를 붙였으면 숫자까지(CitrixBleed 2). 주인 수가 같으면 덜 흔한 낱말, 그다음 긴 것. 표기는 그 CVE 저장소 이름에서 대소문자가 섞인 것 중 가장 많이 쓴 것 | 'Rapid' 만 남거나, 흔한 말이 붙은 이름('spectre-attack')이 별칭이 된다 | test_signal_snapshot |
| 대시보드 '화제 CVE' 칸은 **공개 90일 이내**(검색어 `published:90d` 와 같은 기준) CVE 를 PoC 저장소가 많은 순으로 8건, 같은 수면 최근 공개 순. 칸 설명에 '화제 정도이며 악용 근거는 아님'을 적는다 | 기간을 두지 않으면 Log4Shell 같은 옛 CVE 가 늘 맨 위다 | dashboard.test |
| 별칭은 검색 문구에 넣고(`java4shell` 로 찾는다), `poc:>=10` 처럼 저장소 수로 거른다. 띄어 쓴 별칭은 띄어쓰기를 뺀 표기도 넣는다(`copyfail` · `citrixbleed2`) | 화제가 된 이름은 CVE 레코드 어디에도 없어 검색이 0건이다. 검색은 낱말마다 포함 여부를 보므로 붙여 쓴 검색어가 띄어 쓴 이름에 걸리지 않는다 | dashboard.test |

### 6-4. 번역 (`main.translate_tracked` · `translation.py`)

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| 번역은 **알림 등급(T0 · T1)이거나 최근 공개(`translation_priority_days`)인 행 중 한국어 제목이 없는 것을 먼저** 하고(`get_translation_priority_candidates`), 그다음 CVE 번호 순서로 돈다. 먼저 한 행은 같은 회차에 다시 보내지 않는다 | 번호 순서로만 돌면 번호가 큰 새 알림이 한 바퀴를 기다린다 | test_translation |
| 번호 순서 순회는 **저장소가 번역할 행만 꺼낸다**(`get_translation_backfill_candidates` — 보이는 제목에 한글이 없거나 보이는 설명에 한글이 없고 로마자가 있는 행, 지금 규칙으로 쓸 수 없던 제목은 뺌). 정확한 판정(`translation.wants`)은 Python 이 하고, SQL 은 그 판정이 고를 행을 빠짐없이 담는다 | 표 전체(2026-12 약 2만 2천 행)를 200행씩 상태째 읽으면 보낼 행이 없어도 회차마다 시간이 든다 — maintenance 는 한 번에 6번 돈다. SQL 이 판정보다 좁으면 그 행은 영영 번역되지 않는다 | test_translation (2026-12-01 운영 22,661행: 36행 · 빠짐 0) |
| 번호 순서 순회는 **마지막으로 본 CVE 번호**(pipeline_state `translation_scan_after`) 뒤부터 잇고, 실제로 본 행까지만 전진한다. 그 뒤로 번역할 행이 없으면(빈 응답) 처음으로 되감는다 — 조회 실패는 `StoreError` 라 빈 응답과 섞이지 않는다(§5) | 한도에서 멈춰 놓고 창 크기만큼 밀면 나머지 행은 영영 도달할 수 없다 | test_translation |
| 처리량은 '회차당 N건' 고정값이 아니라 **남은 API 한도와 시간**으로 정한다(§2-1) | 회차 수를 전제한 고정값은 실제 처리량을 예측하지 못한다 | — |
| 번역 후보는 제목과 **설명을 함께** 본다 | 제목만 보면 제목은 한글인데 본문이 영문인 행이 다시는 후보로 안 올라온다 | test_translation |
| 한국어 제목이 없다는 것은 **보이는 제목에 한글이 없다**는 뜻이다(CVE 번호뿐 · 'N/A' 포함 — 설명이 있으면 설명 · CWE 로 제목을 짓는다) | 영어 판정만 보면 'CVE-2026-12345' 같은 제목이 영영 번역 대상이 아니다 | test_translation |
| 제목 규칙: **제목에 취약점 유형을 넣는다** — 출처 제목에 없으면 설명 · CWE 에서 가져와 '제품 + 유형 + 취약점'으로. CWE 는 화면과 같은 이름(`docs/js/cwe.js` 표 → 공식 이름 별칭)으로 넣는다 | 출처에 제목이 없으면 collector 가 '제품 vulnerability'를 지어 넣어 유형 없는 제목이 된다 | test_translation |
| '제품 이름 + 취약점'뿐인 제목(`translation.is_generic_title`)은 **다른 번역을 다 하고 남은 한도 안에서** 회차당 `translation_regen_per_run` 건까지 다시 만든다. 답에도 유형이 없으면 쓰지 않고 표시만 한다. 유형이 있는 '…취약점' 제목은 `ko_rule` 만 적는다 | 한꺼번에 하면 새 CVE 번역이 밀린다. 표시하지 않으면 같은 행을 매 회차 다시 읽는다 | test_translation |
| 유형 없는 제목을 다시 만들 때 **제품 이름은 지금 제목의 것을 그대로 두고 모델에게는 유형만 받는다** — 제목 = '<`translation.product_part`> <유형> 취약점'(`compose_title`). 모델이 유형 앞에 제품 이름을 붙여 답하면 이름 전체가 맞을 때만 뗀다(낱말 하나로는 떼지 않는다) | 제목을 통째로 다시 쓰게 하면 모델이 영향 제품 칸의 이름(CNA 가 적은 소문자 이름 · 첫 제품)을 옮긴다 — 2026-12-01 운영 144건 중 14건이 나빠졌다('Ivanti Sentry' → 'ivanti Sentry', 'NGINX …' → 'F5 NGINX Plus …'). 낱말 하나로 떼면 'Microsoft SQL Server' 의 'SQL' 이 'SQL 인젝션' 을 깎는다 | test_translation · test_restore_titles |
| 유형만 묻는 항목과 번역할 항목은 **한 요청에 섞지 않는다**(`generate_korean_summaries_batch` 가 나누고 `translation.prompt_for` 가 지시문 · 답 키를 고른다) | 지시문과 답의 키(`type_ko` · `title_ko`)가 달라 섞으면 한쪽 답을 읽지 못한다 | test_translation |
| 끝이 '취약점'인 제목을 고르는 SQL 에서 **낱말을 `replace()` 로 겹겹이 지우지 않는다** — 판정은 Python 이 한다 | 겹겹 `replace()` 는 SQLite 가 'parser stack overflow' 로 거절한다 | test_translation |
| **깨진 묶음 답은 읽을 수 있는 항목만 쓰고, 한 건씩 다시 보내지 않는다**(`translation.parse_batch_answer`). 못 읽은 항목은 표시 없이 다음 회차로. 번호(n)가 없는데 하나가 빠진 답은 버린다 | 한 건씩 다시 보내면 묶음 하나가 여러 번 호출이 되어 회차 시간을 다 쓴다. 번호 없이 빠지면 어느 답이 어느 CVE 것인지 모른다 | test_translation |
| **번역은 gemma 만 쓴다**(`config._TRANSLATION_CHAIN`) | gemini 두 모델은 AI 분석이 쓰는 모델이라 하루 한도를 함께 센다 — 번역이 분석 한도를 다 쓴다 | test_translation |

### 6-5. 대시보드 숫자 · 검색어

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **숫자는 세는 기준을 필터와 맞춘다**(`HAS_SOURCE` · `context.js`) | 타일은 티어 기준, 칩은 신호 기준이면 같은 말인데 숫자가 다르다 | dashboard.test |
| **KPI 숫자는 그 칸의 검색어로 연 목록 건수로 센다**(`kpiCount`) — 전체 데이터 전에는 같은 판의 `cve-context.json` · `stats.json` | 칸 정의와 목록 정의를 따로 두면 언젠가 갈라진다 | dashboard.test |
| **필터 상태는 검색줄 한 곳에만 있다.** 조건 칩 · 대시보드 숫자는 누르면 검색어를 넣고 빼거나(칩), 다른 필터를 풀고 목록으로 가 검색어를 넣는다(`goToQuery`) | 조작 지점이 갈리면 어디서 무엇이 걸렸는지 알 수 없고, 누른 숫자와 열린 목록 건수가 달라진다 | dashboard.test |
| 검색은 공백으로 끊어 **토큰마다 AND** | 한 덩어리 substring 이면 서로 다른 칸에 걸친 검색이 안 되고 어순을 탄다 | dashboard.test |
| 검색 중이면 목록에 **걸린 제품**을 띄운다(첫 번째가 아니라) | 영향 제품이 많은 CVE 에서 찾은 제품이 안 보여 '없네' 하고 지나친다 | — |
| 제품 · 벤더 **목록에서 고른 이름은 같은 이름만** 건다. 일부만 아는 이름은 검색어 `vendor:` · `product:`(공백 무시 · 포함) | 포함 여부로 걸면 `Windows` 가 `Windows Server 2019` 까지 잡아 옆에 적힌 건수와 다르다 | dashboard.test |
| 검색어 `cwe:` 는 **번호가 같은 것만** | `cwe:79` 가 CWE-798 · CWE-1179 까지 잡는다 | dashboard.test |
| `has:` · `no:` · `unknown:` 에 **없는 값은 아무것도 통과시키지 않고** 조건 줄에 '지원하지 않는 조건 <입력한 그대로>'로 알린다(누르면 그 조각만 빠짐, 조건 수에 넣지 않음). 값은 자기 속성만 본다(`hasOwnProperty`) | 오타(`has:foo`)가 안내 없이 0건이거나, 옛 코드처럼 전부 통과시킨다. `has:constructor` 같은 객체 속성 이름이 전체 목록을 고른다 | dashboard.test |

**대시보드 KPI 6개** — 칸마다 검색어가 있고, 숫자는 그 검색어로 연 목록 건수다.

| 칸 | 검색어 | 세는 것 | 숫자 아래 줄 |
|:---|:---|:---|:---|
| 추적 중 CVE | (전체) | `stats.cve.total` — Argus 가 최근 90일 안에 평가 · 갱신한 CVE(`updated_at`, 알림 상태가 있는 행). CVE 공개일 기준이 아니다 | `+N 최근 7일 공개` (`published:7d`) |
| 24시간 알림·갱신 | `recent:24h` | export 시각 기준 24시간 안에 Argus 시각(`date` = 알림을 보낸 시각과 CVE 레코드 갱신 시각 중 늦은 것, 둘 다 없으면 공개일)이 든 CVE — export 의 `recent_24h` 와 같은 규칙. Argus 가 행을 다시 저장한 시각(`updated`)은 넣지 않는다 | 그중 `Critical N · KEV N` |
| CISA KEV | `has:cisa-kev` | CISA KEV 카탈로그 등재(`is_kev`)만 | `+N 최근 7일 등재` (`kev:7d`). 등재일 파일 전이면 '악용 근거 전체 N건' |
| 무기화 | `has:weaponized` | 무기화된 exploit 코드 = Metasploit 모듈 ∪ Exploit-DB 항목 | 출처별 건수 `MSF N · EDB N` (약칭은 설명에 풀어 쓴다) |
| 공개 PoC | `has:poc` | PoC-in-GitHub 공개 저장소 — 공개돼 있다는 사실이며 공격 발생이 아니다 | 'GitHub 공개 저장소 기준' |
| AI 발견 | `has:ai` | AI 가 찾아 책임공개된 취약점 — 발견 출처 정보이며 AI 분석이 아니다 | `+N 최근 7일 공개` (`published:7d has:ai`) |

**무기화 · 공개 PoC 에는 변화(+N)를 적지 않는다.** 추적 목록에는 지금 값(`has_metasploit_module` · `has_poc` …)만 있고 그 값이 언제
생겼는지는 저장하지 않는다 — 날짜 없이 '최근 7일 +N'을 만들면 지어낸 숫자가 된다. 변화를 적는 칸도 모두 화면의 검색어로 센 값이라
누르면 같은 건수의 목록이 열린다.

**최근 동향 카드 3장** — 주요 지표 6칸 바로 아래. 카드 숫자는 그 검색어로 연 목록 건수이고, 카드 안 세 줄은 그 목록의 앞부분이다.

| 카드 | 검색어 | 카드 안 순서 | 기준 줄 |
|:---|:---|:---|:---|
| KEV 신규 등재 | `kev:7d` | 등재일 최신 → CVSS | `미 연방기관 기한 3일 안 N건` (`due:3d`, 누르면 목록). 줄마다 등재일만 적는다 |
| 최근 24시간 Critical | `recent:24h sev:critical` | CVSS 높은 순 | `알림·갱신 N건 중` (`recent:24h`) |
| 공개 익스플로잇이 나온 새 CVE | `published:7d has:exploit` | CVSS 높은 순 | `최근 7일 공개 N건 중` (`published:7d`) |

카드의 행을 누르면 상세가 열리고, 이전 · 다음은 그 카드 목록의 순서를 따른다(위치 칸에 'KEV 신규 등재 · 2 / 11'처럼 범위를 적는다).
KEV 등재일은 `cve-evidence.json`(CI)에만 있어 처음 쓸 때 받는다 — 받는 중이면 '받는 중', 못 받으면 0 이 아니라 '셀 수 없습니다'로 적는다.

**날짜 검색어** — 기준일은 데이터를 만든 시각(`stats.json` 의 `generated_at`)의 UTC 날짜라 `recent:` 와 같은 기준이다.
`Nd` 는 기준일을 포함한 N일이다(`published:7d` = 기준일과 그 전 6일). 기준일 뒤 날짜는 넣지 않는다.

| 검색어 | 뜻 |
|:---|:---|
| `sev:critical` … `sev:none` | 심각도 (CVSS 대표값 기준, `none` = 점수 없음) |
| `published:7d` | CVE 공개일이 최근 N일 안 |
| `kev:7d` | CISA KEV 등재일이 최근 N일 안 (등재일 파일이 있어야 센다) |
| `due:3d` | CISA KEV 이면서 미 연방기관 기한(KEV `dueDate` — 미국 연방 민간기관의 조치 기한)이 기준일부터 N일 안(기준일 포함) |

검색 문법 전체와 `has:` 값은 §13.

### 6-6. 목록 · 상세

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| 티어는 목록에 **배지로 내보내지 않는다** — 악용 상태는 위협 신호 칸이 말한다. 화면에는 상세 머리글에만 'Argus 알림 등급'(누르면 근거)으로 적는다(§13) | 같은 사실을 두 칸에 쓰면 열이 넓어지고 읽기 어렵다 | — |
| 목록 기본 정렬은 CVE 번호(최신 번호 먼저), 번호 아래 날짜는 CVE 공개일. '갱신 최신순'이면 그 자리와 머리글이 CVE 레코드 갱신일로 바뀐다(칸에는 하나, 마우스를 올리면 둘 다). 알림 등급순은 정렬에서 고르고 같은 등급 안은 CISA KEV → 공개일 최신 → EPSS 높은 순(`withinTier`). 정렬 이름은 목록 머리에 늘 보인다 | 알림 시각 · 행 저장 시각으로 정렬하면 정비 작업이 저장 시각을 바꿔 옛 CVE 가 첫 쪽에 올라온다. 기준을 숨기면 순서를 이해할 수 없다 | dashboard.test |
| Argus 시각(`date`)은 알림을 보낸 시각과 CVE 레코드 갱신 시각(`record_updated`) 중 늦은 것, 둘 다 없으면 공개일이다(`export_dashboard_data.event_time`). 행을 다시 저장한 시각(`updated_at`)은 넣지 않는다 — `updated` 는 증분 병합 · 보존 기준으로만 쓰고 화면에 내지 않는다 | 정비 작업으로 저장만 된 옛 CVE 가 '24시간 알림·갱신' · `recent:` · 주간 리포트에 섞인다 | test_record_dates |
| **인라인 이벤트 핸들러(`onclick` 등) · 페이지 안 스크립트를 쓰지 않는다** — 누르면 하는 일은 `data-action` 과 `cve-dashboard.js` 의 `ACTIONS` 한 곳(문서 클릭 처리)에서 부르고, 값(CVE ID · 제품 이름)은 `data-*` 에서 읽는다. 저장한 테마 · 메뉴 상태는 `js/boot.js` (머리, 스타일보다 먼저) | CSP(`script-src 'self'`)가 그 버튼 · 스크립트를 막는다. 코드 문자열에 넣은 이름의 역슬래시 · 따옴표가 코드로 읽힌다 | ui.test · browser.test · dashboard.test |
| **cve.html · index.html 머리 맨 앞(charset 바로 다음)에 CSP `<meta>`** — cve.html 은 `default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'`, index.html 은 스크립트 · 연결 없이 같은 꼴. style 속성만 허용한다. 다른 사이트의 자원 · eval · 페이지 안 스크립트 · 인라인 핸들러를 쓰려면 정책부터 정한다 | 정책을 넓히면 막던 길이 열린다. 새 코드가 정책에 걸리면 그 기능이 운영에서 조용히 멈춘다 — GitHub Pages 는 응답 헤더를 정할 수 없어 `<meta>` 뿐이고, 위반 보고(`report-uri`) · `frame-ancestors` 도 쓸 수 없어 위반은 브라우저 콘솔에만 보인다 | ui.test · browser.test |
| CSV 에서 `= + - @` 로 시작하는 칸은 앞에 `'` 를 붙인다 | 스프레드시트가 제목 · 제품명을 수식으로 실행한다 | dashboard.test |
| 1 미만 확률은 **100% 로 반올림해 보이지 않는다**(`epssPct`). 0.1% 미만은 소수 둘째 자리까지 | 0.99999 가 100.00% 로 보여 예측이 확실처럼 읽힌다. 0.04% 를 '0.0%'로 적으면 0 으로 읽힌다 | dashboard.test |
| **휴대폰 폭(320 · 360 · 393px)에서 화면 넷과 상세가 가로로 넘치지 않는다** — 접힌 칸 · 메뉴 · 팝업을 열어도. 띄어쓰기 없는 긴 글(경로 · 패키지 이름 · 링크 글)은 아무 데서나 줄을 바꾸고(`overflow-wrap: anywhere`), 알림 등급 팝업은 배지 줄이 좁으면 줄 왼쪽 끝에 붙인다 | 제목 · 요약 · 패키지 이름 · 화제 CVE 줄이 화면 밖으로 나가 화면이 옆으로 밀린다(2026-11-30 실측) | browser.test |
| 화면 스크립트는 전역 하나를 함께 쓴다 — **같은 이름을 두 번 선언하지 않는다** | 뒤에 읽는 파일이 조용히 덮어 한쪽 기능이 동작하지 않는다 | ui.test |
| 라이트 토큰 두 블록(OS 설정 · 테마 버튼)은 같은 값이다 | 테마 버튼으로 고른 라이트와 OS 라이트가 다르게 보인다 | ui.test |

### 6-7. 화면 문구

번역투 · 기계적인 말투를 피한다.

| 규칙 | 예 |
|:---|:---|
| 화면 설명 버튼 이름은 '설명' | '읽는 법' 대신 |
| 출처에 정보가 없으면 '미확인' | '모름' 대신. '없음'(출처가 없다고 기록한 것)과 구분한다 |
| 조사는 붙여 쓰고, 받침은 읽는 소리로 가른다 | 'KEV 는' → 'KEV는', 'EOL은' (`VM.josa`) |
| 영어 제목 · 부제목을 달지 않는다 | 'Threat Overview' · 'Top Correlations' 대신 '30일 CVE 공개' · '신호 조합' |
| 한국어 문장에 줄표(—)를 쓰지 않는다 | 'A — B' 대신 두 문장으로. 코드 주석 · 내보내기 형식은 예외 |
| 누가 무엇을 했는지 쓴다 | '파생 계산' 대신 'Argus 계산 결과', 'upstream' 대신 '제조사', '사이클' 대신 '릴리스' |
| 한 번 적은 주의는 되풀이하지 않는다 | 필요하면 툴팁(`title`)으로 옮긴다 |
| 알림 등급 이름은 Slack 알림과 같게 둔다 | '관측된 악용 · 악용 임박 · 관찰 · 신호 없음' — Slack 알림(`src/notifier.py`)과 같은 이름. 2026-11-24 T1 을 '무기화 임박' → '악용 임박'으로 바꿨다. '무기화'는 KPI(Metasploit ∪ Exploit-DB)와 뜻이 달라 등급 이름으로 쓰지 않는다 |

### 6-8. 취약점 유형 (CWE)

`docs/js/cwe.js`(이름 · 풀이 · 고르는 법)와 `docs/js/cwe-data.js`(MITRE CWE 목록에서 만든 공식 영문 이름 ·
추상화 수준 · 분류 이름, `src/update_cwe.py`). 라이선스는 §9.

- **이름**: 그 CWE 가 붙은 CVE 의 제목 · 요약에서 약점을 가리킬 때 가장 많이 쓰인 말. 결과를 뜻하는 말('원격 코드 실행' · '권한 상승')은
  쓰지 않는다. 그래서 영어가 더 많이 쓰이면 영어(Use-After-Free · Path Traversal), 약자면 약자(XSS · SSRF), 한국어가 많으면 한국어
  (SQL 인젝션 · 인증 우회). 공식 이름을 옮긴 말은 사이트의 다른 글에 거의 나오지 않아 알아보기 어려웠다(실측: CWE-416 요약의 79%가
  'use-after-free', '해제 후 사용' 0%).
- **풀이**: 무엇이 잘못된 결함인지 한 줄 — MITRE 설명을 바탕으로 Argus 가 쓴 글. 원인을 넓게 묶은 CWE 는 끝에 '(넓은 분류)'.
- **범위**: 표가 CWE 가 있는 CVE 대부분을 덮는다(실측 기록 2026-09-29). 표에 없으면 공식 이름의 따옴표 안 별칭 → 30자 이하면 공식
  이름 → 번호. 폐기된 번호는 늘 번호, 분류(Category) 번호는 '구체적인 약점이 아님'을 알린다. 풀이는 지어내지 않는다.
- **고르는 법**: 여러 개면 더 구체적인 것 하나 — 추상화 수준 Variant › Base › Compound › Class › Pillar, 분류 · 폐기 · 모르는 번호는
  맨 뒤, 같은 수준이면 레코드에 적힌 순서(183건이 첫 번째 CWE 와 달라진다. 예: CWE-200 + CWE-89 → SQL 인젝션).
- **갱신**: CWE 는 몇 달에 한 번 새 판이 나온다 — 예약하지 않고 `python src/update_cwe.py` 로 손으로 다시 만든다(살아 있는 약점이
  800개 미만이면 잘린 파일로 보고 쓰지 않는다). 새 판에서 표의 번호가 폐기되면 `tests/cwe.test.js` 가 알려 준다.

검사: `tests/cwe.test.js` · `tests/test_update_cwe.py`.

---

## 7. AI 발견 (`ai_provenance.py`)

구조화된 피드는 Anthropic 공개 레저(ANT ID) 하나다. 나머지(Big Sleep · ZeroPath · XBOW · CodeMender · AIxCC)는 CVE `credits` 필드 매칭이다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **정밀도가 전부다** — `openai` · `anthropic` · `AI` 같은 일반어는 넣지 않는다 | 자유 텍스트(크레딧)를 보고 판단하므로 패턴을 조금만 넓혀도 소속을 발견 주체로 오인한다(`Kostya Kortchinsky \| OpenAI` 는 OpenAI 소속 **사람** 연구원이다) | — |
| 레저 응답의 Content-Type 을 확인한다 | 사이트가 HTML 셸을 돌려줄 때 그걸 데이터로 읽는다 | — |

---

## 8. 예산 (`config.py` 의 `PERFORMANCE` · `ALERTS`)

값은 `src/config.py` 에만 둔다. 키마다 무엇을 막는지:

| 키 | 무엇 | 왜 이 키가 있나 |
|:---|:---|:---|
| `fast_max_changes` | fast-lane 한 회차가 판정하는 변경 수 상한(배치 경계에서 자른다, §1) | 한 회차가 데드라인 안에 끝나야 워터마크가 남는다 |
| `fast_deadline_minutes` | fast-lane 이 스스로 마무리(워터마크 저장)하는 시각 | Actions 타임아웃 전에 끝내야 한다 |
| `snapshot_cap` | 소스측 대조가 한 회차에 처리하는 신규 수(§3) | EPSS 모델 갱신 때 수천 건이 한꺼번에 임계를 넘는다 |
| `bulk_deadline_minutes` | bulk-lane 시간 예산 | Actions 타임아웃 |
| `translation_batch_size` · `translation_concurrency` | 번역 묶음 크기 · 동시 호출 수 | 모델의 TPM · RPM |
| `translation_backfill_pool` | 번호 순서 순회의 창 크기(§6-4) | 예전 고정 예산(`translation_backfill_per_run`)은 §2-1 의 이유로 없앴다 |
| `translation_minutes` | 회차당 번역 시간 상한(환경 변수 `ARGUS_TRANSLATION_MINUTES`) | 늘리면 뒤의 공식 룰 재확인 시간이 준다 |
| `translation_daily_reserve` | 번역 예산을 셀 때 남겨 두는 하루 한도 비율(§2-1) | — |
| `translation_priority_days` | 먼저 번역하는 '최근 공개' 범위(§6-4) | 알림 등급(T0 · T1)은 공개일과 상관없이 먼저 한다 |
| `translation_regen_per_run` | '제품 이름 + 취약점' 제목 다시 만들기 회차당 상한(§6-4) | 다른 번역을 다 하고 남은 한도 안에서만 |
| `analysis_per_run` | 회차당 AI 분석 리포트 보강 수(`backfill_reports`) | 분석 모델의 하루 한도 |
| `analysis_refresh_per_run` | 회차당 AI 분석 다시 만들기 상한(`refresh_reports`, §4-1) | 번역 시간을 뺏지 않게 |
| `analysis_refresh_reserve` | 다시 만들기를 멈추는 하루 한도 남은 회수(두 분석 모델 합, §4-1) — 새 알림 분석 몫 | 평소 새 고위험 알림은 하루 10~60건(실측 2026-12-08) |
| `max_rule_recheck` | 탐지 룰이 없던 CVE 의 공식 룰 재확인 · 알림 예산(§6-2) | 운영에서 정한 값을 따른다(2026-11-11 운영 기준으로 맞춤) |
| `max_rule_refresh` | 이미 탐지 룰이 있던 CVE 의 스냅샷 갱신 수(§6-2) | 〃 |
| `max_consecutive_failures` | 격리까지의 연속 실패 수(§1) | 독약 레코드가 워터마크를 영구 고정하는 것을 막는다 |
| `quarantine_retry_hours` | 격리 뒤 다시 시도하기까지(§1) | — |
| `max_workers` | 레코드 받기 · 수집 병렬 수(그 두 배로 쓴다) | — |
| `ALERTS` 의 `bundle_over` | Slack 묶음 기준(§3 · §4 · §6-2) — 출처 하나의 새 건수 · 회차의 개별 알림 · 회차의 룰 갱신 CVE 가 이 수를 넘으면 한 통 | 출처 쪽 대량 변경이 CVE 마다 알림이 됐다(2026-11-24~30 하루 평균 563건) |

Actions 분은 **무제한**이다(public 저장소). '2,000분/월' 제약은 private 저장소 기준이다.

AI 모델은 Google AI Studio 하나이고 역할마다 2단이다 — 분석 `config.ANALYSIS_MODELS`, 번역 `config.TRANSLATION_MODELS`(gemma 만, §6-4).
한도는 모델별로 따로 잡힌다(§2-1).

---


## 9. 라이선스 (실제 LICENSE 파일 확인)

원문은 2026-09-29 에 다시 확인했다(각 저장소 LICENSE · 배포 파일 머리말 · 약관 페이지).

| 소스 | 라이선스 | 의무 |
|:---|:---|:---|
| CVE (cvelistV5) | **CVE Program Terms of Use** — 저장소에 LICENSE 파일이 없고 README 가 약관을 가리킨다 (CC0 아님) | MITRE 저작권 표기(`Copyright © 1999-<올해>, The MITRE Corporation.`)와 약관의 CVE Usage 라이선스 문구를 **원문 그대로** 재현. 'CVE' 는 ™ — cve.org 약관 원문(`CVEProject/cve-website` 의 `TermsOfUse.vue`, 배포된 번들도 같음)이 `(CVE™)`다. SPDX 사본(`CVE-TOU`)은 `(CVE®)`로 적혀 있어 다르다 — 인용은 링크한 cve.org 원문을 따른다. 등록상표(®)는 로고 |
| CWE (MITRE) | **CWE Terms of Use** (`cwe.mitre.org/about/termsofuse.html`) — 연구 · 개발 · 상업 목적 사용 허락, 사본마다 조건 | MITRE 저작권 표기(`Copyright © 2006–<올해>, The MITRE Corporation.`)와 약관 문구를 **원문 그대로** 사본에 함께 싣는다 — `docs/js/cwe-data.js` 머리(생성기 `src/update_cwe.py` 의 `TERMS_TEXT`) · 데이터 출처 화면 '약관 원문' · 하단 저작권 줄. 옮기는 것은 약점의 공식 영문 이름 · 추상화 수준 · 분류 이름뿐(설명 · 예시 · 관계는 싣지 않는다). 한국어 이름 · 한 줄 풀이는 MITRE 설명을 바탕으로 Argus 가 쓴 글(`docs/js/cwe.js`) |
| MITRE ATT&CK (Enterprise) | **ATT&CK Terms of Use** (`attack.mitre.org/resources/legal-and-branding/terms-of-use/`, 2026-12-08 확인) — 연구 · 개발 · 상업 목적 사용 허락, 사본마다 조건 | MITRE 저작권 표기(`© <올해> The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.`)와 라이선스 문구(`ATT&CK®`, `MITRE's` — 원문 그대로)를 사본에 함께 싣는다 — `data/attack_techniques.json` 의 `_copyright` · `_license` · `_trademark`(생성기 `src/update_attack.py`) · 데이터 출처 화면 '약관 원문' · 하단 저작권 줄. 옮기는 것은 기법 번호 · 공식 영문 이름 · 전술뿐. 전술의 한국어 이름은 Argus 가 붙인 이름 |
| CISA KEV · SSVC/vulnrichment | CC0 1.0 (kev-data · vulnrichment LICENSE) | 없음. KEV 는 CISA 로고 · DHS 문장 사용 금지, CISA · DHS 보증으로 읽히게 쓰지 않는다 |
| EPSS (FIRST.org) | 라이선스 표기 없음 · 무료 | 제품 · 출판물에 쓰면 출처 표기 **요청**(EPSS FAQ) |
| nuclei-templates | MIT (© 2025 ProjectDiscovery) | 표기. 본문은 싣지 않는다(§6) |
| Splunk security_content | Apache-2.0 (develop 브랜치에 NOTICE 파일 없음) | 라이선스 링크 · 룰 링크 |
| YARA Forge | **룰마다 원 저장소 라이선스** (YARA Forge 는 `license_url` 만 준다) | `src/rule_license.YARA_REPOS` 에 적은 저장소만 본문 게재: signature-base · SEKOIA Community = DRL 1.1, ditekshen · volexity = BSD-2-Clause, elceef = MIT, craiu = GPL-3.0. BSD · MIT 저장소는 LICENSE 에 적힌 저작권 문구를 룰마다 `holder` 로 남겨 룰 위에 적는다(ditekshen `Copyright 2021 by ditekSHen (https://github.com/ditekshen/detection).` · volexity `Copyright 2022 by Volexity, Inc.` · elceef `Copyright (c) 2022 Marcin Ulikowski`, 2026-09 기준 8건) — 2026-09 실측으로 이 룰들의 본문에는 저작권 문구가 없었다. DRL 은 작성자 · 룰 링크 · 라이선스로 충분하고, craiu 저장소에는 저작권 문구가 없어 작성자 표기로 대신한다. **LICENSE 파일이 없는 저장소**(fboldewin · StrangerealIntel · sbousseaden · SIFalcon — `license_url` 'N/A', 2026-09 실측 5건)와 표에 없는 저장소의 룰은 **본문 없이 링크만** |
| Metasploit | BSD-3-Clause (© 2006-2026 Rapid7) | 표기. 모듈 이름만 싣는다 |
| SigmaHQ sigma | DRL 1.1 | 룰마다 author · 룰 링크 · 라이선스 이름과 링크 |
| Emerging Threats Open | **BSD** — 배포 LICENSE 기준 SID 2000000–2799999 (`Copyright (c) 2003-2026, Emerging Threats`). 같은 파일의 SID 1–3464 · 100000000–100000908 은 GPLv2, 2800000–2900000 은 ET Pro | 저작권 표기 · 조건 · 면책 문구 보존 — 전문을 데이터 출처 화면 '약관 원문'에 싣는다. **색인은 BSD 범위 SID 만 싣는다**(`rule_license.et_open_sid_ok`). 2026-09 실측: snort-2.9.0 · suricata-5.0 · suricata-7.0 의 활성 룰은 모두 BSD 범위 |
| Snort Community Rules | **GPLv2** (`community.rules` 머리말 · 묶음의 LICENSE. © 2001-2026 Sourcefire, Inc. 및 각 작성자. VRT 라이선스 §2.3 은 Community Rules 가 대상이 아니라고 적는다) | 저작권 표기 · GPLv2 링크 |
| nomi-sec/PoC-in-GitHub | **CC0 1.0** (LICENSE 확인) | 없음 — 다만 **URL 만 인용하고 PoC 원문은 게시하지 않는다** |
| Exploit-DB | 링크만 사용 | 원문 미게시 |
| NVD (NIST) | U.S. Government Work · NVD API Terms of Use | **"This product uses the NVD API but is not endorsed or certified by the NVD." 필수** (API 약관 Attribution 문구 그대로) |
| OSV.dev | **소스 DB별 상이** — GHSA CC-BY 4.0 · Ubuntu CC-BY-SA 4.0 · Rocky Linux BSD · AlmaLinux MIT 등 | 소스별 조건. 패키지명·버전 문자열만 게시 |
| VulnCheck KEV | 무료 · 커뮤니티 이용 조건 | **눈에 띄는 출처 표기 필수** — 데이터를 'VulnCheck KEV'로 표시하고(상세 근거 행), 하단에 "This product uses VulnCheck KEV." |
| Anthropic CVD 레저 | 명시 없음 | 사실만 인용, 데이터셋 재배포 금지 |
| endoflife.date (API v1) | MIT (`Copyright 2020 endoflife.date contributors`) | 저작권·허가 고지 보존 — `data/lifecycle.json` · `data/lifecycle_catalog.json` 의 `license.notice`+`license.text` 가 upstream LICENSE 원문 그대로. **제품 설명(Wikipedia CC BY-SA 3.0 유래)·아이콘(CC-BY-SA-4.0)은 싣지 않는다** |
| ~~Elastic detection-rules~~ | Elastic License 2.0 | **거부** — source-available, 서비스 제한 |

탐지 룰의 라이선스 표기는 `src/rule_license.py` 한 곳에서 정한다 — 색인(`build_rule_index`) ·
스냅샷(`rule_manager`) · export(`_credited` · `normalize_rules`)가 모두 이것을 쓴다. 화면은
`docs/js/context.js` 의 `RULE_LICENSE` · `ruleTerms` 로 출처가 정해진 룰을 같은 표기로 적는다 —
**위 표 · `rule_license.py` · `RULE_LICENSE` 는 같은 값을 말해야 한다**(`tests/test_rule_license.py` ·
`tests/context.test.js` 가 같은 기대값으로 본다). 한쪽만 고치면 화면의 고지와 계약이 갈라진다.
실제로 갈라진 적이 있다: 옛 사전은 ET Open 을 MIT, Snort Community 를 'MIT / GPLv2(레거시)'로,
YARA 를 '룰별 상이'로만 적었다.

export 는 증분이라 바뀐 행만 DB 에서 다시 읽는다. 그래서 `normalize_rules` 가 이월된 행까지
모든 행의 룰 표기를 매번 맞춘다(여러 번 적용해도 결과가 같다) — 옛 표기와 싣지 말아야 할 본문이
배포본(`docs/data/cves.json`, 누구나 받을 수 있다)에 남지 않는다.

### 9-1. 화면에 반드시 상시 표기되는 것

**하단(`<footer class="site-footer">`)에는 늘 보여야 하는 고지만 둔다** — 접지 않는다.

- NVD 문구 · "This product uses VulnCheck KEV."
- MITRE 저작권 표기(CVE 레코드 · 취약점 유형 CWE · 공격 기법 ATT&CK) · endoflife.date 저작권(MIT) · EPSS 출처(FIRST.org)
- 면책 한 줄(출처 데이터를 모아 보여 준다 · 대응 전에 제조사 권고문 확인)과 '데이터 출처' 화면 링크

**출처별 이용 · 재배포 · 표기 조건은 데이터 출처 화면의 표 한 곳에만 둔다** (`EN.SOURCES[id].terms`,
`EN.SOURCE_GROUPS` 순서). 표 아래 '약관 원문'에 CVE Usage 라이선스 문구(원문 그대로, `CVE™`) · CWE 이용약관 문구
(원문 그대로, `CWE™` — `cwe-data.js` 머리의 문구와 같아야 한다, `tests/ui.test.js`) · ATT&CK 저작권 표기와 라이선스 문구(원문 그대로,
`ATT&CK®` — `data/attack_techniques.json` 의 문구와 같아야 한다, `tests/ui.test.js`)와 ET Open BSD 전문을 싣는다. 모달 각주와 하단은 이 화면을 가리키기만 한다 — 조건을 두 곳에 두면
갈라진다(예전에는 탭과 하단에 같은 출처를 두 번 적었다).
룰 개별 라이선스 · 저작권 문구 · author · 룰 원문 링크는 탐지 룰 목록의 그 룰 줄(본문 바로 위)에 `renderRuleList` 가 함께 찍는다 —
본문을 펼치지 않아도 보인다.
표의 설명(`terms[].note`)은 이름과 링크만으로 알 수 없는 조건만 명사로 짧게 적는다 — CVE · CWE · ATT&CK(저작권 표기 · 약관 문구) · NVD(고지 문구) ·
OSV(원 DB 라이선스) · VulnCheck(출처 표기 필수) · EPSS(출처 표기 요청). CC0 · BSD · MIT · Apache · GPL · DRL 은 이름과 링크로 충분하다.
'Argus 가 이렇게 싣는다'는 설명은 두지 않는다 — 조건은 하단 · 약관 원문 · 룰 표기가 채우고, 링크만 두는 출처는 설명 카드가 말한다.

하단에 **없어야 하는 것**: 조건 표 · 접는 칸(NVD 문구는 '눈에 띄게' 표기해야 한다), AI 도구 · 요금제
(번역 · 분석은 사실을 주는 출처가 아니다. Google 약관은 파이프라인 계정에 적용되고 화면 표기 의무가 없다),
저장 · 배포 · 알림 구성(Turso · GitHub Pages · Slack — 운영 정보다). '전부 무료·재배포 허용' 같은
한 줄 요약도 쓰지 않는다 — 소스마다 조건이 다르고, 틀린 요약이 실제로 있었다(CVE 를 CC0 로 적었다).

출처 표에 **없어야 하는 것**: `GitHub Advisory` 행. 코드 어디서도 따로 가져오지 않는다 —
GHSA 는 OSV 덤프 안에 간접 포함될 뿐이라 OSV 행의 조건에만 적는다. `trickest` 도 같다 — PoC 출처는
`nomi-sec/PoC-in-GitHub` 하나다. 내부 엔티티(Argus 계산 · 룰 색인 · AI 번역)도 표에 싣지 않는다.

**운영자가 지킬 것 — Google AI Studio 무료 등급**: 무료 등급(Unpaid Services)의 입력 · 출력은 Google 이
제품 개선에 쓰고 사람이 검토할 수 있다. 약관이 "기밀 · 민감 · 개인 정보를 넣지 말라"고 적는다.
지금 보내는 것은 공개 CVE 데이터뿐이다(`analyzer.facts_of`: CVE ID · 설명 · CWE · CVSS · 영향 제품 · 수정 버전 · 참고 링크 5개 ·
KEV · SSVC · EPSS · 무기화 여부 · 찾은 공개 탐지 룰 이름, §4-1. 번역도 공개 제목 · 설명). **사내 자산 목록 ·
내부 취약점 스캔 결과 같은 비공개 데이터를 프롬프트에 넣는 기능을 붙이면 무료 등급을 쓰면 안 된다.**

### 9-2. 실제로 접속하는 호스트 (무료 범위 확인용)

| 호스트 | 무엇 | 비용 |
|:---|:---|:---|
| `raw.githubusercontent.com` | cvelistV5 · Metasploit · nuclei · PoC-in-GitHub · 룰 원문 | 무료 |
| `api.github.com` | SigmaHQ·Splunk tarball, 주간 리포트 | **인증 시 5,000회/시 · 무토큰 60회/시** |
| `services.nvd.nist.gov` | CVSS·CPE 백필 | 무료 (**키 없으면 8.0초/요청**, 키 0.7초) |
| `www.cisa.gov` | KEV 피드 | 무료 |
| `epss.empiricalsecurity.com` | EPSS 전량 CSV.gz (FIRST.org 배포 호스트) | 무료 |
| `api.vulncheck.com` | VulnCheck KEV `/v3/backup/` | 커뮤니티 무료 |
| `storage.googleapis.com` | OSV 생태계 덤프 (OSV.dev 실제 전송 경로) | 무료 |
| `gitlab.com` | Exploit-DB 미러 CSV | 무료 |
| `rules.emergingthreats.net` · `www.snort.org` | 네트워크 룰 | 무료 |
| `github.com/YARAHQ/yara-forge/releases` | YARA 룰 묶음 | 무료 |
| `red.anthropic.com` | AI 발견 취약점 원장 | 무료 |
| `endoflife.date` | 제품 수명주기 API v1 — 하루 1회 `/api/v1/products/full` 한 번(§12) | 무료 · 키 없음 |
| Google AI Studio (SDK) | Gemini·Gemma 번역·분석 | **무료 티어 RPM/TPM/RPD 한도 내** |
| Turso (libSQL) | 저장 | 무료 티어 — 읽은 행 수로 센다(§11) |
| Slack Incoming Webhook | 알림 | 무료 |
| `*.github.io` | 배포본 자체 조회 (패키지 사전 등) | 무료 |

유료로 넘어가는 소스는 **없다**. 감시할 것은 두 가지 —
`build_rule_index._github_tarball` 이 토큰 없이도 동작해 익명 60회/시에 조용히
걸릴 수 있고, `osv_index` 가 주간 ZIP 을 캐시 없이 받는다.

**Grype를 안 쓰는 이유**: 코드는 Apache-2.0이지만 grype-db는 패키지↔버전 *매칭* 데이터라
악용 신호가 아니다 — 1차 목표에 기여하지 않는다. 게다가 Anchore가 집계 데이터를
재라이선스하지 않아 원출처 조건(GHSA CC-BY-4.0, RedHat/SUSE/Oracle OVAL 벤더 약관)이
그대로 따라온다. 2단계에서 *로컬 도구*로 쓰는 건 문제없다.

VulnCheck 커뮤니티 티어는 `/v3/backup/`이다. `/v3/index/`는 상위 티어 전용이라
유효한 토큰으로도 401이 난다.
---

## 10. 운영에서 지킬 것 · 로그에서 정상인 것 · 검사

로그에 자주 뜨지만 **문제가 아닌 것**:

- `[WARNING] CVE-…: 레코드 없음 (404)` — Exploit-DB 등이 참조하는 CVE ID 가 아직 cvelistV5 에 공개되지 않은 경우다(예약만 된 상태).
  저장하지 않으므로 다음 회차에 다시 잡고, 공개되면 그때 처리된다. 다만 이 건수가 수백으로 늘면 `snapshot_cap` 을 잠식하므로 그때는
  재시도 상한을 둬야 한다.
- `[WARNING] 일괄 번역 transient 오류(gemma-4-31b-it 1/3): 503 UNAVAILABLE` — Google 쪽 과부하다. `transient` 는 `_TR_STAGE_ADVANCE` 에
  있어 몇 번 다시 시도한 뒤 폴백 모델로 넘어가고, 그것도 실패하면 그 묶음은 표시 없이 다음 회차가 다시 보낸다(§4). 파이프라인은 계속 돈다.

### 지킬 것

- 넓은 `except` 가 곳곳에 있어 버그가 **조용한 실패**로만 보인다. 배포 전에는 `src/check_syntax.py`(문법만, 결정 기록 2026-11-24 '1차 개선')가 돌고, 동작은
  이 저장소의 검사(아래)가 본다. 예전 pyflakes 검사(`tests/test_lint.py`)는 2026-09-04 검사 정리 때 지웠다.
- Slack 메시지(즉시 알림 + 묶음 + 룰 알림) 하루 10~30통 유지(2026-12 8차 뒤 예상 평소 약 25통, 실측 2026-12-01). 출처 쪽 대량 변경은
  묶음이 막는다 — 그래도 하나씩 보낸 알림이 50건을 넘는 날이 잦으면 `risk.py` 임계를 재조정한다(VulnCheck KEV 가 한꺼번에 올리는 날은
  하나씩 보내기로 해서 90건대가 나올 수 있다, DECISIONS 2026-12-01).
- 탐지 → Slack p95 15분 미만.
- DB 스키마는 손으로 만들지 않는다 — `turso_schema.apply()` 가 연결할 때마다 세운다(§11).
- **대시보드 데이터(`docs/data/*.json` · `docs/data/detail*/`)를 커밋하지 않는다.** Actions 가 만들어 Pages 아티팩트로 배포하고, 파이프라인
  상태는 Turso `pipeline_state` 에 있다. `.gitignore` 가 막고 있으므로 예외를 뚫지 않는다(브랜치로 서빙하던 시절 시간당 커밋으로 `.git` 이
  크게 불었다).
- **예외: 제품 수명주기 `data/lifecycle.json`(추적 제품)과 `data/lifecycle_catalog.json`(endoflife.date 전체 목록)은 저장소 루트 `data/` 에
  커밋한다**(`docs/data/` 가 아니다). `update-lifecycle.yml` 이 하루 한 번 받아 **내용이 바뀐 파일만, 바뀐 날만** 커밋한다(`generated_at` 만
  다르면 쓰지 않는다). 두 파일 모두 제품 한 줄 · 릴리스 한 줄로 써서 커밋 차이에는 바뀐 줄만 남는다. upstream 이 죽어도 저장소에 마지막
  정상본이 남는다. 배포 때 `fetch_published.seed` 가 JSON 을 검증하고 `docs/data/` 로 복사한다(`lifecycle_aliases.json` 도 같다). 저장소
  사본이 없거나 깨졌으면 배포본을 이월한다.
- **ATT&CK 표 `data/attack_techniques.json` 도 저장소 루트 `data/` 에 둔다**(`docs/data/` 가 아니다 — 거기는 화면 데이터 자리이고
  gitignore 다). 없으면 AI 분석을 하나도 만들지 않는다 — 알림 분석은 CVE 마다 'ATT&CK 표가 없어 분석을 검증할 수 없다', 리포트 보강 ·
  다시 만들기는 통째로 건너뛰며 'ATT&CK 표(…)가 없어 AI 분석을 만들 수 없다'를 남긴다(2026-12-08 운영 반영 때 `docs/data/` 에 올라가
  그 회차 묶음 알림 20건의 분석이 만들어지지 않았다, 실측 기록 2026-12-08).
- **`docs/` 는 곧 배포되는 사이트다.** 여기 두는 파일은 전부 공개된다 — 참조되지 않는 파일을 남기면 그대로 공중에 실린다.
- **운영 저장소(Argus)에는 `tests/` 를 두지 않는다.** 코드는 이 저장소에서 검사하고, 받은 데이터는 `update_lifecycle.py` 가 따로 검증한다(§12).
  이 저장소의 `update-lifecycle.yml` 검사 단계는 `tests/` 가 없으면 건너뛰고, 운영 워크플로에는 이 단계를 두지 않는다. 운영에서 깨진 코드가
  배포되는 것은 배포 전 코드 문법 확인(`src/check_syntax.py`)이 막는다 — 문법만 보고 동작은 보지 않는다.
- 운영으로 옮길 때 주석을 지우더라도 **`docs/js/cwe-data.js` 머리의 MITRE 저작권 표기와 CWE 이용 약관 원문은 남긴다.** 약관이 사본마다
  싣도록 요구하는 고지다.

### 검사

```
TZ=UTC python -m unittest discover -s tests -p 'test_*.py'
TZ=UTC node --test tests/*.test.js
```

`tests/browser.test.js` 는 실제 브라우저(Playwright · Chromium)로 화면을 연다. Playwright 가 없거나 브라우저를 띄우지 못하면 건너뛴다
(GitHub Actions 의 `update-lifecycle.yml` 검사 단계도 건너뛴다). 이 컨테이너에서 약 50초 걸린다. 내려받은 배포 데이터로도 돌릴 수 있다:
`ARGUS_UI_DATA=<data 폴더> [ARGUS_UI_CVES=CVE-…,CVE-…] node --test tests/browser.test.js`(CVE 를 주지 않으면 패키지가 가장 많은 것 · 근거가 가장
많은 알림 등급 · 제목이 가장 긴 것을 고른다).

| 파일 | 확인하는 것 |
|:---|:---|
| `tests/lifecycle.test.js` | `lifecycle.js` — 상태 계산(Python 과 같은 표) · 버전 → 사이클 · CPE/PURL/이름/규칙 매칭 · 검색어 값 |
| `tests/context.test.js` | `context.js` — 신호 10종의 yes/no/unknown 경계 · 상관의 `!` · 근거 행렬 · 탐지 룰 라이선스 표기(출처 기준 · 옛 표기 바로잡기 · 라이선스 없는 YARA 는 링크만) · 같은 엔진의 룰도 온 곳이 다르면 근거 행을 나눔 · 룰 원문 링크(색인 url · ET Open 분류 파일 + SID 위치 · Snort Community 룰 문서 · 모르는 분류와 http(s) 가 아닌 주소는 링크 없음 · 근거 행도 같은 링크) · 집계 · 품질 점검 · CI 사전 계산이 브라우저 계산과 같은지(지문 · 직렬화 왕복) · 탐지 룰은 Sigma · Snort · Suricata · Splunk · YARA 만(nuclei 점검 템플릿 제외, 어떤 룰인지 없으면 미확인 · 사유) · 엔진 계열(`RULE_FAMILIES` 순서 · 판은 하나로) · 예전 키 `patched` · `rules` 없음 |
| `tests/evidence.test.js` | `build_context.js` 의 원 출처 날짜 — CSV 파싱 · 파이프라인과 같은 CVE 매칭 · 캐시 없음/일부 · 출처 불일치 · 출처별 집계 · 동시 발생 · 일별 심각도 · 최근 공개가 직접 센 값과 같은지 |
| `tests/entities.test.js` | `entities.js` · `viewmodel.js` — 있음이면 근거가 이어지고(근거 id 가 엔티티에 있음) 있음이 아니면 근거가 없으며 모름은 사유가 있다 · 증거마다 출처 엔티티 · 유형 · 연결 방법 · 원 출처 날짜는 `cve-evidence.json` 에서만 · 제목/설명의 출처 · AI 글이 사실 엔티티에 없음 · 버전 범위 · KPI/행렬/상관 = 집계 · 출처 표는 외부 출처만 한 번씩(건수는 모르면 null) · 이용 조건 설명(CVE · CWE · ATT&CK 저작권 표기 · 약관 문구 …) · 예약 주기(CWE · ATT&CK 수동) |
| `tests/pages.test.js` | 화면용 파일(5차) — 목록 파일(상세 전용 필드 없음 · 룰은 온 곳만) · 목록용 패키지(이름 · 지문이 전체와 같음 · 고친 버전 CVE) · 상세 조각(CVE 마다 조각 하나 · 전체 행 · 패키지 · 원문 · 출처 날짜) · 쓰는 순서와 실패 때 목록 파일 지우기 · 받는 방식 셋(목록 · 전체 · 알림 링크)이 전체 파일로 그린 것과 같음(신호 · 검색 · 조건 칩 · 출처 건수 · 상세 본문) · 받는 파일(목록은 cves.json · 원문 파일을 받지 않음, 알림 링크는 조각 하나와 작은 파일만) · 조각을 기다리는 동안 · 못 받았을 때 · 알림 링크에서 다른 화면 · 검색 · 다른 CVE 로 갈 때 목록을 받음 · 조각이 없으면 예전처럼 · 지문이 안 맞으면 전체 패키지 · JSON 내보내기는 목록 칸만 |
| `tests/dashboard.test.js` | 화면 스크립트 전체를 가짜 DOM 에서 실행 — 변경 전 회귀 · KPI 6칸(숫자 = 검색어 목록 건수, 숫자 아래 변화) · 새 검색어(날짜 · 심각도 포함) · 최근 동향 카드 3장(KEV 카드는 등재일만 · 미 연방기관 기한 링크) · 대시보드 숫자(상관 · 행렬 · 줄/칸 전체 · 관련 검색어) = 목록 건수 · 사전 계산으로 먼저 그리기 · 목록(5칸 · 유형 칩 · 요약 조각 · CVE 공개일 · 기본 정렬 CVE 번호순(숫자로) · 공개일순 · 갱신 최신순(첫 칸 날짜 · 머리글이 갱신으로, 마우스 설명에는 둘 다) · 등급 구분 줄과 같은 등급 안 순서(KEV · 공개일 · EPSS) · 지원 상태 칩 · '외 N' · 영향 버전 한 줄 표기(경계가 같은 구간))/최근 본 CVE(10건 · 이 브라우저에만 · 저장이 막혀도 동작)/조건 칩(늘 모두 펼침 · 칩에 숫자 없음, 건수는 설명에 · 출처가 판단한 CVE 수 · VulnCheck KEV 가 CISA KEV 를 싣는다는 설명 · '필터' 숫자는 필터 안 조건만)/상세(레코드 시각 — CVE 공개 · 레코드 갱신 · 알림 시각은 알림 보낸 CVE 만, 내부 저장 시각 없음 · 등급 근거 · 제목 옆 유형 · 유형 칸 · KEV 등재 후 며칠 · 미 연방기관 기한 문구 · 원문 · 원 출처 날짜 · 출처 간 차이(관련 신호 칸 안 · CVSS 는 기술 정보) · 미확인 사유 · '자세히'는 그 줄 아래 그 신호 칸만(처음 닫힘 · 한 번에 하나 · 다시 누르면 닫힘 · 칩도 같은 칸 · EOL · 수정 버전은 그 칸으로 · 나란히 보기에서는 오른쪽 칸만 스크롤) · 탐지 룰 목록(룰마다 한 줄 · 라이선스 표기 · 본문은 눌러서 · ET Open · Snort Community 링크 · nuclei 템플릿만 있는 CVE 도 줄로 · 링크만 싣는 YARA · nuclei))/수명주기(분류 접힘 · 이름 격자 · 지원 중인 버전 먼저 · 제품에 있는 단계만 칸 · 검색(별칭 · 태그 통째로 · 숫자는 버전만) · 90일 안에 EOL = lifecycle.js 로 센 값 · 기준일이 바뀌면 다시 셈 · 목록 못 받음 · 이스케이프 · CVE 없음)/출처 화면(출처 표 · 이용 조건 링크) · 화면 전환 URL · 나란히 보기 · 방문 기록 · 검색 미리보기 · 테마 · 내보내기 스키마 · 필터 정리(지운 예전 값은 0건 · 지원하지 않는 조건 안내(입력한 그대로 · 누르면 그 조각만 빠짐 · 조건 수에 넣지 않음) · 객체 속성 이름 값 · 예전 신호 버튼과 같은 뜻의 검색어 = 변경 전 결과) · 엔진별 탐지 룰(`has:snort` … · 판을 하나로 · 둘 다 · nuclei 는 룰 색인에만 있어도 · 목록 태그 순서와 '외 N' · nuclei 태그 · 칩 건수) · '필터' 안 세 묶음 · 자동완성(엔진 · `weaponized` · `conflict`, 예전 값 없음) |
| `tests/ui.test.js` | `cve.html` 뼈대 — 화면 5개와 사이드바(최근 본 CVE 칸 없음) · 스크립트 의존 순서 · 목록 5칸 · 설명 버튼과 카드 · 접어 둔 칸의 패널 · 제품 수명주기 화면(검색 · 90일 버튼 · 분류 칸만, 옛 필터 · 스타일 없음) · 하단은 접지 않은 필수 고지만(CWE · ATT&CK 저작권 포함) · 약관 원문(CVE™ · CWE™ = `cwe-data.js` 머리 · ATT&CK® 저작권 표기 · 라이선스 = `data/attack_techniques.json` · ET Open BSD) · 이용 조건은 데이터 출처 화면 한 곳(§9-1) · 화면 스크립트끼리 전역 이름이 겹치지 않음 · 페이지 안 스크립트 · 인라인 이벤트 핸들러 · `javascript:` 주소 없음, 쓰는 `data-action` 과 처리표(`ACTIONS`)가 서로 맞음, `boot.js` 는 머리에서 스타일보다 먼저 · 두 페이지의 CSP(charset 바로 다음, 정한 정책 그대로, 하나만) · 조건 줄 세 줄 순서 · 대시보드 순서(주요 지표 → 최근 동향 → 신호 조합 · 30일 공개)와 2/3 · 1/3 격자 · 목록 · 상세 새 스타일(신호 칸 · 칩 줄 · 룰 목록, 한 줄 룰은 줄바꿈, '출처별로 보기' · 룰 상자 스타일 없음) · 라이트 토큰 두 블록(OS 설정 · 테마 버튼)이 같음 · 뷰 모델 없이도 목록 · 검색 · 상세 머리글 동작 · ID 칸 폭(넓은 목록 = 나란히 보기) · '공개' 글자는 카드에서만 |
| `tests/cwe.test.js` | `cwe.js` — CWE 번호 정리(NVD 표기 제외) · 여러 개면 더 구체적인 것(추상화 수준 · 같으면 레코드 순서) · 한국어 이름 · 풀이 · 표에 없는 번호(별칭 → 30자 이하 이름 → 번호, 폐기 · 분류 표시) · 표의 번호가 모두 현재 MITRE 목록의 살아 있는 약점 |
| `tests/test_update_cwe.py` | `update_cwe.py` — MITRE XML(네임스페이스 · zip) 파싱 · 모르는 추상화 수준 · 판 번호 없음 · 잘린 파일은 거부 · 번호순 출력 · 사본에 저작권 표기 · 약관 문구 · 바뀐 것 없으면 쓰지 않음 · 실패하면 기존 파일 그대로 · 저장소의 `cwe-data.js` 검증 |
| `tests/test_update_attack.py` | `update_attack.py` — MITRE STIX 묶음 파싱(판 · 매트릭스 순서의 전술 · 살아 있는 기법 · 이름 공백 · 다른 킬체인 단계는 뺌) · 대체 번호 따라가기(두 번 대체 · 폐기 번호로 대체되면 폐기) · 모르는 전술 · 전술 없는 기법 · 판 번호 없음 · 잘린 파일은 거부 · 번호순 한 줄씩 · 사본에 저작권 표기 · 라이선스 문구 · 상표 · 약관 주소 · 바뀐 것 없으면 쓰지 않음 · 실패하면 기존 파일 그대로 · 저장소의 `attack_techniques.json` 검증(생성기 모양 그대로 · 대체 번호는 살아 있는 기법 · 하위 기법의 상위 기법) |
| `tests/test_analysis.py` | AI 분석 10차(§4-1) — ATT&CK 표 · 전술 이름 읽기(영문 · shortname · 한국어 · 괄호 · 옛 Defense Evasion) · 하위 기법 표시 · 단계 검증(공식 이름 · 전술 어긋나면 번호만 지움 · 없는 번호 · 폐기 번호 · 대체 번호와 그 전술 · 모르는 전술 · [추정] · 4단계 상한) · 화면 모양 그대로 엮기 · 대응 방안 버전 대조(링크 · 퍼센트 · CVSS 는 안 봄 · '8.1' ≠ '8.1.3' · 배포판 접미사 · 버전대 3.3.x · 12.6.0.* · 범위 1.0~1.5 · 5개 상한) · 악용 줄은 근거가 있을 때만(비면 근거로 채움 · 근거 없는 주장은 버림) · basis · stale 판정 · 지시문 근거 묶음 · 없는 묶음은 none · 상한(같은 수정 버전은 배포판을 묶음 · 버전이 없는 패키지는 뺌 · 긴 버전 목록은 항목 경계에서 자름) · '3단계 이상' 없음 · 답 모양 검사 · 룰 요약 · 룰을 먼저 찾아 지시문에 · rule · basis 저장 · 표가 없거나 답이 없으면 만들지 않음 · 긴 시나리오 · `_save` 의 stale 표시(실패 횟수 지움 · 같은 근거면 그대로) · 다시 만들기 줄(근거 바뀜 → 예전 판 KEV → T0 → T1 · T2 · 분석 없음 · 3번 실패 제외 · 상한 세기 · 인덱스 순서로 읽음 · 다음 판) · 옛 표에 컬럼 붙이기(두 번 해도 한 번 · 실패해도 연결은 됨) · `refresh_reports`(순서 · 전량 export · 남김 · 상한 · 실패 횟수 · 잇단 실패 3건이면 멈춤 · 분석하는 사이 생긴 근거 · 조회 실패면 쉼 · ATT&CK 표가 없으면 리포트 보강과 함께 통째로 건너뛰고 실패 횟수를 적지 않음) |
| `tests/test_lifecycle.py` | `update_lifecycle.py` — 응답 파싱(없는 값은 null) · 상태 표(JS 와 같은 표) · 날짜 칸 구분 · **요청 한 번(`/products/full`)으로 두 파일** · 잘린 응답 · 이름 없는 제품 · 제품 하나 문제면 그 제품만 이월 · 전체 목록이 20% 넘게 줄면 쓰지 않음 · 바뀐 날만 씀 · 실패하면 두 파일 모두 그대로 · 전체 목록과 추적 파일의 날짜가 같음 · 화면 fixture(`lifecycle_catalog_sample.json`) = 생성 결과 · 커밋된 두 파일 검증 |
| `tests/test_export_facts.py` | export 의 `cve-facts.json` — 원문 제목 · 설명 · CNA · 제품 출처 · 번역 출처(`o`) 판정 · 증분 병합 · 배포본 없음(전량 export) · 조회 오류(쓰지 않고 배포본 이월) · 내보낼 때 EPSS 를 전량 파일로 다시 채움(이월된 행 포함 · 못 받거나 잘린 파일이면 DB 값 · 파일에 없는 CVE 는 그대로) |
| `tests/test_rule_license.py` | `rule_license.py` — 출처별 라이선스(ET Open BSD · Snort Community GPLv2 · Sigma DRL · Splunk Apache) · YARA 원 저장소별 라이선스 · LICENSE 없는/모르는 저장소는 링크만 · 여러 번 적용해도 같음 · export 가 이월된 행까지 바로잡음 · 스냅샷이 링크만 둘 룰의 원문을 받지 않음 · 색인이 ET Open 의 BSD 범위 SID 만 실음 · 색인이 CVE 를 출처가 적는 방식(`reference:cve` · Sigma 태그 · YARA 룰 이름)으로 찾고 주석 처리된 룰은 뺌 · 스냅샷이 색인의 네트워크 룰을 다 싣고 엔진별로 묶음 |
| `tests/test_rule_refresh.py` | `rule_refresh.py` · `rule_manager.missing` — 스냅샷에 지금 색인의 룰이 빠진 CVE 중 이 색인으로 아직 다시 보지 않은 것만(만든 뒤 1시간 안에 본 것은 한 번 더 · 시간대가 달라도 시각으로 비교) · KEV · CVSS · EPSS 순 · 룰이 없던 것은 알림 예산 안에서 먼저, 남는 자리는 기존 대상 · 이미 룰이 있던 것은 스냅샷을 바꿈(못 찾거나 원문을 다 못 받으면 이전 스냅샷 유지) · 시간 예산 · 방금 만든 스냅샷은 빠진 룰이 없고(DB 를 거친 꼴), 같은 룰의 새 판(rev · Sigma modified · Splunk version, 판을 적지 않은 옛 색인은 견주지 않음)은 다시 보며, 색인의 룰이 없는 스냅샷(CVE 당 3건으로 자르던 때의 것) · 옮겨진 링크는 빠진 것 · 옛 색인(`generated_at` 없음)은 예전 동작 · 탐지 룰과 nuclei 점검 템플릿 가르기(`found_kind` · `has_detection`, 키를 빠짐없이) · 스냅샷의 탐지 룰로 나눔(nuclei 만 있던 것 · 어떤 룰인지 없는 것은 탐지 룰이 없던 것) · 주간 리포트 '공개 탐지 룰 확보'(nuclei 만 · 엔진 없는 공식 룰 표시는 세지 않음). 탐지 룰 갱신(`changes`) — ET 세 판을 SID 한 줄로 · 판이 다른 묶음은 / 로 · 탐지 조건이 바뀌었는지 메타데이터만인지(한 판이라도 바뀌면 바뀜) · Splunk version · Sigma modified · 새 룰 · 오래된 룰이 화면에 들어온 것은 새 룰이 아님(최근에 고쳐 이 CVE 를 단 것은 새 룰) · YARA 는 링크가 옮겨도 본문이 같으면 알리지 않음 · 본문 없는 룰 · nuclei · 사라진 룰은 알리지 않음 · 갱신이 새 룰보다 먼저. `refresh_known` 의 알림(CVE 하나에 한 통 · 10건 넘으면 묶음 · 알림이 나간 뒤에만 저장 · 실패하면 '곧 다시 확인' · 바뀌지 않은 것은 알림 없이 · 알림을 켜지 않은 색인은 조용히) · `after` · 색인의 판(`build_rule_index.version_of`) |
| `tests/test_fast_lane.py` | `fast_lane.plan_watermark` — 실패는 워터마크를 붙잡고 세 번째에 격리 · 시간 부족은 세지 않음 · 성공하면 격리 해제 · 격리 재시도 실패는 시각 갱신 뒤 포기 · 격리 기간이 끝난 CVE 를 변경분에 추가 · 철회된 CVE 내리기 · 빈 따라잡기 구간의 워터마크 |
| `tests/test_notifier.py` | `notifier.py` — 바깥 글 이스케이프 · section/header 길이 한도 · 쓸 수 있는 첫 참고 링크만 버튼으로 · 4xx 는 재시도하지 않고 429 는 재시도 · '공식 룰 발견'은 탐지 룰만 세고 함께 찾은 nuclei 는 '점검 템플릿 (탐지 룰 아님)'으로 탐지 룰 뒤에 덧붙임 · 즉시 알림 머리글(T0 '🚨 즉시 대응' · T1 '⚠️ 악용 임박'). 묶음 — 묶인 것이 없으면 보내지 않음 · 출처별 · 등급별 건수 · 위 8건(T0 먼저 · CVSS 순) · '외 N건' · KEV 는 따로 보낸다는 안내 · 쓸 수 있는 대시보드 주소만 버튼 · 보낸 뒤 비움 · 실패하면 남김 · 같은 CVE 는 한 줄(새 트리거 합침) · 기준은 하나씩 보낸 알림만 셈(KEV 새 등재 · 보내지 못한 것 제외). '탐지 룰 갱신' 한 통(갱신 · 새 룰 줄 · 새 본문 · 상세 리포트 버튼)과 묶음(건수 · 위 8건 · '외 N건') |
| `tests/test_alert_bundle.py` | 묶음 알림 — 실제 `pipeline.process` · `flush_digest` · 메모리 SQLite 의 `TursoStore` · 실제 `SlackNotifier`(전송만 가짜): 대량 변경 출처는 묶음 한 통이고 발화 이력 · 알림 시각은 묶음 뒤에만 · 다음 회차는 다시 알리지 않음 · KEV 새 등재는 묶음 안에서도 하나씩(오래된 CVE 라도) · 이미 KEV 로 알린 CVE 의 새 신호는 묶음 · 한 회차 10건 뒤로는 묶되 KEV 는 하나씩 · 묶음이 실패하면 이력을 남기지 않고 다음 처리 때 다시 · 묶은 알림은 AI 분석을 만들지 않음 · silent 처리는 알림을 건드리지 않음 · T2 만이면 아무것도 보내지 않음 · 11-23 Exploit-DB 일괄 수정 재현(회차마다 80통 → 2통). 두 레인 연결(가짜 대조 · 레코드): bulk-lane 은 큰 출처를 묶고 분석을 건너뜀 · 작은 출처는 하나씩 · fast-lane VulnCheck 는 한꺼번에 와도 하나씩 |
| `tests/test_record_dates.py` | CVE 레코드 갱신 시각 — `record_time`(UTC 초 단위 · 시간대 없으면 UTC · 소수점 일곱 자리 · 못 읽으면 '') · `parse_record` 의 `record_updated`(출처에 없으면 '') · 상태와 함께 저장 · `event_time`(알림 · 레코드 갱신 중 늦은 것, KST · 없으면 공개일 · 저장 시각은 넣지 않음) · 정비로 다시 저장한 옛 CVE 는 24시간에 안 듦 · 알림 · 레코드 갱신은 듦 · 스키마 5 · `get_ids_missing_state_key`('' 제외 · 최근 저장 순 · 키 이름 검증) · 백필이 `updated_at` 을 바꾸지 않음 · 백필(채움 · 출처에 없음 '' · 못 받은 것은 그대로 · 전량 export 요청 · 시간 예산 · 대상 없음) |
| `tests/test_tier.py` | `risk.py` · `export_dashboard_data._tier_of` — Metasploit 만이면 T1(즉시 알림) · KEV · VulnCheck · SSVC active 가 있으면 T0 · 이미 알린 행은 다시 알리지 않음 · 근거 순서 · 저장 T0 + 발화 이력 Metasploit → T1 · 관측된 악용은 T0 그대로 · 발화 이력으로 저장 등급을 높이지 않음 · 알린 등급보다 낮추지 않음 · 발화 이력 없는 옛 행 · 알림 트리거가 아닌 키 무시 · 지금 신호가 우선 · 보존 대상 그대로 |
| `tests/test_signal_snapshot.py` | PoC 색인 — 별칭(주인 3명 이상 · 표기는 색인 전체에서 · 대문자로 이어 붙인 이름 · 페이로드 이름 제외 · nuclei · Metasploit 이름 · …2Root) · 숫자 없는 별칭(흔한 말 끊기 · 두 낱말 · 뒤 숫자 · 한 주인의 여러 계정 · 덜 흔한 낱말 먼저 · 글에 있는 낱말 · 글 낱말 안의 낱말 · 조각이 모두 글에 있는 이름 제외 · 4개 CVE 이상 제외 · 흔한 말이 붙은 두 낱말 제외 · 원문이 별칭으로 적은 이름(known as · aka · 제목 '제품: 이름 -')은 화면 글에 없으면 싣고, 괄호 안 aka · called · 코드 이름 제목은 아님) · 저장소 수 · 링크 · 공개일 파싱(날짜 없는 제목 · 링크 없는 제목 · 번호가 틀린 제목) · 이번 시(時)에 받은 것만 재사용 · `cache_get(since=)` · PoC 소스 최초 기록 예외(공개 90일 이내 · 날짜 없음 · 추적 안 함만, 최신순으로 여러 회차에 걸쳐, 전부면 기록만) · 다른 소스의 순서 · 대조 결과의 새 건수(상한 전 전체 · 다음 회차는 남은 것 · 기준을 '넘어야' 묶음 · 최초 기록 예외는 판정할 것) · 재시드가 PoC 스냅샷을 남겨 둠 · `WEAPONIZABLE_CWE` 의 CWE-288 과 메모리 손상 제외 |
| `tests/test_export_facts.py` 의 `AttentionRefreshTests` | export 의 별칭 · PoC 수 갱신 — 이어받은 행도 지금 색인으로 · 등급은 그대로 · 판정 때 PoC 가 없던 행은 PoC 값을 빼고 · nuclei 이름은 PoC 없이도 · 색인을 못 읽으면 그대로 · 숫자 없는 별칭은 숫자 꼴이 없고 PoC 가 있던 행만 · 화면 글과 제품, 원문 제목, 원문 설명을 나눠 넘김(`MainTests` 는 main 이 원문과 자르기 전 제품을 넘기는지) |
| `tests/dashboard.test.js` 의 별칭 테스트 2개 | 목록 배지(출처 · 다른 이름 · 저장소 수) · 별칭 검색(띄어 쓴 별칭은 붙여 쓴 표기로도) · `poc:` 검색어 · 상세 배지와 PoC 행 저장소 수 · 화제 CVE 칸(공개 90일 이내 · 많은 순) · 뷰 모델 없이도 배지 · 검색 |
| `tests/test_store_patch.py` | `TursoStore.patch_states`(메모리 SQLite 로 같은 SQL) — 고친 키만 바뀌고 그 사이의 변경이 남음 · `affected` 를 고치면 벤더 표시 갱신 · 상태 없는 행 · 없는 ID 는 만들지 않음 · 키 이름 검증 · 전량 export 표시 읽기/지우기 · 보존 조회의 offset |
| `tests/test_translation.py` | 번역 — 실제 `main.translate_tracked` · 메모리 SQLite 의 실제 쿼리 · 가짜 모델로: 서버 오류 · 시간 초과 · 답에서 빠진 항목은 표시 없이 다음 회차에 다시 보냄 · 영어 답은 '시도함'을 적고 같은 규칙이면 다시 안 보냄 · 판 없는 옛 '시도함'은 다시 봄 · CVE 번호뿐인 제목은 설명 · CWE 로(지시문에 '(none)' · 제품 · CWE 이름) · CVE 번호 답은 제목이 아님 · 알림 등급 → 최근 공개 → 번호 순서, 먼저 한 행은 다시 안 보냄 · 유형 없는 제목만 다시 만들고 답에도 유형이 없으면 안 씀 · 유형 있는 '…취약점'은 표시만 · 다시 만들기는 남은 한도 안에서 회차 상한까지 등급 순. 쿼리(우선 대상 · 제외 · 순서 · 꺼내는 키) · 판정(제목 필요 · 유형 없는 제목 · 영어 유형 표현과 제품 이름 가르기 · CWE 이름 · 표가 없으면 번호 · 영향 제품 · 답 → 저장 키) · 지시문 · 번역은 분석 모델을 쓰지 않음 · 깨진 묶음 답(잘림 · 한 항목 깨짐 · 객체만 · 쉼표 빠짐 · 0부터 센 번호 · 감싼 객체 · 번호 없이 하나 빠지면 버림 · 읽을 것이 없으면 (None, 'parse')) · 깨진 답이면 읽은 항목만 쓰고 한 건씩 다시 보내지 않으며 못 읽은 항목은 표시 없이 다음 회차에 한 묶음으로 · 9차: 번호 순서 순회는 번역할 행만 꺼내고(제목 원문 · 설명 원문, 지금 규칙으로 쓸 수 없던 제목은 뺌) 마지막 CVE 번호 뒤부터 이으며 끝에 닿으면 처음으로 · 유형 없는 제목은 유형만 물어 지금 제품 이름 뒤에 붙임(영향 제품 칸의 다른 이름 · 부품 이름을 붙인 답도 다듬음 · 'SQL' 같은 낱말 하나로는 안 뗌 · '보안' 같은 답은 안 씀) · 유형 질문과 번역은 다른 요청 · 설명이 영어면 유형과 함께 설명도 · 제품 이름 떼기(끝의 '의' · '보안' · '다수') · 유형 답 읽기(type_ko · title_ko 로 답해도) · maintenance 번역은 진척이 없으면 멈춤 · 빈 답은 '빈 답'으로 따로 세고 끝난 이유 · 입력 차단 · 안전 차단 · 조각 · 토큰 수를 경고에 남김(실제 SDK 응답으로도) · 표시 없이 다음 회차에 다시 · 다음 모델로 안 넘김 · 글자가 있는데 못 읽으면 그대로 '답 형식 깨짐' · 번역 요청은 생각 끄기(minimal) · 모델이 거절하면(400 · thinking) 설정 없이 다시, 다음 요청부터는 처음부터 없이 · 상관없는 400 은 설정을 끄지 않음 · AI 분석 요청에는 생각 설정이 없음 |
| `tests/test_restore_titles.py` | 제목 되돌리기(`restore_titles.py`) — 예전 제목 다시 만들기가 제품 이름까지 바꾼 제목만 되돌림(소문자 이름 · 'and' · 다른 제품 · 벤더를 붙인 것도) · 제품 이름 그대로 유형만 붙은 제목 · 아직 예전 제목 · 없는 행은 둠 · dry-run 은 쓰지 않음 · 되돌릴 때 제목 키만 바꾸고 ko_rule 0 · ko_tried '' · 전량 export 요청 · 되돌린 행은 제목 다시 만들기가 다시 꺼냄 · 두 번 돌려도 같음 · `data/title_restore.json` 2,894건이 모두 유형 없는 제목 |
| `tests/test_official_rules.py` | 실제 `main.check_for_official_rules` · 가짜 DB · Slack · 룰 색인 — 색인이 없으면 아무것도 적지 않음 · 탐지 룰이 새로 생기면 알림 1건(제목 · 대시보드 링크)과 스냅샷 · 다음 회차는 다시 알리지 않음 · 제목이 없으면 CVE 번호 · nuclei 만이면 알림 없이 스냅샷 · nuclei 만 있던 CVE 에 탐지 룰이 생기면 알림 · 아무것도 없으면 확인 시각만 · 원문을 다 못 받거나 조회 오류면 '곧 다시 확인'(6일 전)이고 다음 CVE 계속 · 시간 예산이 끝나면 남은 CVE 에 손대지 않음 · 이미 탐지 룰이 있던 CVE 는 갱신 알림을 처음 켠 색인이면 알림 없이 스냅샷만, 그 뒤 색인이면 '탐지 룰 갱신'(제목 · 상세 링크) 뒤 저장 · 다음 회차는 다시 알리지 않음 · 갱신 알림이 실패하면 옛 스냅샷을 지키고 다음 확인 때 다시 · `_rule_updates_on`(처음엔 색인 시각을 기록하고 조용히 · 그 뒤 색인부터 켬 · 시각 없는 옛 색인은 기록하지 않음) · **Slack 전송이 실패하면 룰을 저장하지 않고 다음 회차가 다시 알림**(만든 지 6일이 넘은 색인이면 다음 색인 때). Gemini 클라이언트 — `main` 을 들여와도 만들지 않음(다른 프로세스로 확인) · 여러 스레드가 처음 써도 하나 · 만들다 실패하면 '기타' 오류이고 한도 자리를 쓰지 않음 |
| `tests/browser.test.js` | 실제 브라우저로 393 · 360 · 320px — 화면 넷(대시보드 · 목록 · 수명주기 · 출처)과 상세가 가로로 넘치지 않음(문서 폭 · 보이는 요소 · 블록 안의 글, 접힌 칸 · 메뉴 · 팝업 · 설명 버튼을 하나씩 열어서도) · 상세가 열림(알림 링크 = 조각 하나 · 목록에서 누르기 · 화면용 파일이 없을 때 전체 파일) · 받는 방식(`dataMode`) · 스크립트 오류 · 콘솔 오류 · 예상 밖 요청 실패 없음. 누르면 하는 일(`data-action`)은 1280px 에서 실제로 눌러 그 자리에서 바뀌는지 본다 — 쪽 넘김 · 내보내기 4종(파일 이름까지) · 조건 칩 · 목록 행 · 탐지 룰 '자세히' · 룰 본문 · 복사 · 데이터 출처 링크 2곳 · 상세 닫기 · 영향 제품 순위 · 수명주기 '더 보기'(쪽 넘김을 보려고 이 검사에서만 행 60개를 더 넣는다). 모든 화면이 CSP 아래에서 돈다 — 위반이 콘솔에 하나라도 남으면 실패, 페이지 안 스크립트를 넣으면 막히는지(CSP 가 실제로 걸렸는지), index.html 이 대시보드로 넘어가는지도 본다. 화면 준비 판정은 함수로 넘긴다(문자열 판정은 CSP 의 eval 금지에 걸린다). 데이터는 fixture 에 운영 데이터의 가장 긴 값(제목 57자 · 설명 81자 경로 · 50자 패키지 이름 · 패키지 40개 · 영향 제품 30개 · 알림 근거 7개)을 가진 CVE 한 건을 더한 것(`tests/helpers/site_files.js`, 다른 검사의 기준값은 그대로) |

이 저장소의 `update-lifecycle.yml` 이 갱신 전에 같은 명령을 돌리고, 실패하면 데이터를 쓰지 않는다. 운영 워크플로에는 이 단계가
없다(§10). 배포 전 코드 문법 확인은 `python src/check_syntax.py`(문법만, 네트워크 없음).
네트워크도 `docs/data/` 도 쓰지 않는다(브라우저 검사는 로컬에 띄운 서버만 쓴다) — 전부 `tests/fixtures/` 와 저장소의 `data/lifecycle_aliases.json` 이다.
endoflife.date 응답은 `tests/fixtures/endoflife_v1/` 에 실제 v1 응답을 줄여 둔 사본을 쓰고, 상태 계산은
Python·JS 가 같은 표(`lifecycle_status_cases.json`)를 확인한다.

`tests/fixtures/dashboard_baseline.json` 은 수명주기 기능을 넣기 **전** 커밋(`0f68020`)의
`cve-dashboard.js` 로 만든 회귀 기준이다. 목록·상세는 화면을 새로 짰으므로 HTML 이 아니라 **의미로** 비교한다 —
검색·필터·정렬·페이지 결과(행 ID 와 순서) · 통계 · 필터 목록 · CSV/JSON/STIX 내용 · 상세가 연 CVE(ID·제목).
예외는 셋이다. `FIXED_BUGS`(`has:nuclei` · `has:edb` · `has:ransom` · `has:foo`) — 옛 코드는 모르는 `has:` 값을
**전부 통과**시켰다(`has:foo` 가 전체 목록). `CHANGED_KPI`(`stat-kev` · `stat-weapon` · `stat-24h-sub`) — 결정 기록 2026-09-28 'KPI 변경'.
`REMOVED` — 결정 기록 2026-11-23 '필터 정리'에서 지운 것(검색어 `has:msf` · `has:rules` · `has:patched` · `has:kev has:rules`, 신호 버튼 필터
`signal*` 6개, 신호 버튼으로 건 조건 줄 `ui.chips` · `filterCount` · `afterClearSignal`, `stats.kpi`). 같은 뜻의 새 검색어가 있는
것(`signalKev` = `has:kev` · `signalAuto` · `signalAi` · `signalPatched` = `has:patch`, 예전 KPI 의 악용 근거 · PoC · AI 발견 숫자)은
'필터 정리' 테스트가 기준 파일 값과 대조한다. 필터 `combo` 는 신호 버튼 대신 검색어 `has:kev` 로 걸어 그대로 비교한다.
영향 제품 순위(`product-dist`)는 툴팁 문구만 바꿔서 `title` 속성을 빼고 비교한다(칸 구성 · 숫자 · 누르면 거는 필터는 그대로).
알림 등급순의 같은 등급 안 순서(`withinTier`, 결정 기록 2026-11-24 '1차 개선')는 일부러 바꿨으므로 기준과 대조할 때만 그 단계를 끈다(`legacyOrder` —
그러면 예전처럼 알림 시각 최신순). 하네스(`RESET`)는 지금도 알림 등급순으로 비교하며, 새 순서와 기본 정렬은 따로 테스트한다.
JSON 내보내기 버튼(`exports.btnJson`)은 5차에서 목록 칸만 담게 바꿨으므로, 기준 파일 값에서 상세 전용 필드를 빼고 룰을 `rule_sources` 로
줄인 것과 대조한다(`listJson`). 목록 그대로를 문자열로 만든 `exports.json` 은 그대로 비교한다.
고친 동작 · 바꾼 값은 같은 파일의 별도 테스트가 확인한다. fixture `dashboard_stats.json` 의 `recent_24h` 는 2 → 5 로 고쳤다 —
fixture 의 날짜로 export 규칙을 적용하면 5건인데 손으로 적은 2 가 남아 있었다(KPI 숫자 = 목록 건수를 확인하려면 둘이 같아야 한다).
기존 동작을 **일부러** 바꿨을 때만 `node tests/tools/make_dashboard_baseline.js <rev>` 로 다시 만든다.
날짜의 로캘 표기는 ICU 판마다 달라서(실측: Node 22.22.2 `AM 3:00` · 22.23.3 `오전 3:00`) 하네스가 표기 결과 대신
호출 인자를 남긴다.

실제 배포 데이터로 사전 계산을 돌려 보려면(내려받은 `docs/data/*.json` 이 있을 때):

```
node src/build_context.js                      # → docs/data/cve-context.json · cves-list.json · cve-packages-list.json · detail/
node src/build_context.js --today 2026-09-27   # 기준일 고정 (--data-dir · --out · --cache-dir 도 있다)
```

---

## 11. 설정 (README를 지웠으므로 여기 남긴다)

**GitHub Secrets**

| Secret | 발급처 | 필수 |
|:---|:---|:--:|
| `GEMINI_API_KEY` | aistudio.google.com | ✅ |
| `TURSO_DATABASE_URL` · `TURSO_AUTH_TOKEN` | turso.tech (libSQL, 무료 티어) | ✅ |
| `SLACK_WEBHOOK_URL` | Slack Incoming Webhook | ✅ |
| `GH_TOKEN` | GitHub PAT (issues:write) | ✅ |
| `NVD_API_KEY` | nvd.nist.gov | 선택 |
| `VULNCHECK_API_KEY` | vulncheck.com | 선택 (있으면 T0 커버리지↑) |

**DB 스키마** — 손으로 만들 것이 없다. `src/turso_schema.py` 의 `apply()` 가 연결할
때마다 `CREATE TABLE IF NOT EXISTS` 로 테이블 3개(`cves`·`pipeline_state`·
`signal_snapshots`)와 인덱스 9개를 세운다. `turso-check` 작업으로 연결과 스키마를
한 번에 확인할 수 있다.

`cves` 의 `tier`·`published`·`has_analysis`·`analysis_rule` 은 `last_alert_state` JSON 에서 뽑는
**생성 컬럼**이다. 인덱스가 필요한 JSON 경로는 컬럼으로 승격해 전체 스캔을 면한다. Turso 는
**스캔한 행 수로 과금**하므로 인덱스가 속도 문제가 아니라 비용 문제다. 생성 컬럼에는 서브쿼리를 쓸 수 없어(`json_each` 포함)
`has_vendor` 만 파이썬이 계산해 넣는다.

`analysis_rule`(10차, §4-1)은 AI 분석의 규칙 판이다 — 분석 없음 NULL · 근거가 바뀐 분석 0 · 판을 적지 않은 예전 분석 1 ·
그 밖은 적힌 판, 다시 만들기에 3번 실패한 분석은 NULL(`turso_schema.ANALYSIS_RULE_EXPR`). 인덱스
`idx_cves_analysis_rule (analysis_rule, is_kev DESC, tier)` 순서대로 읽고 멈춘다(`+tier` 로 tier 인덱스를 고르지 않게 한다).
그 전에 만든 표에는 이 컬럼이 없어 **연결할 때 `ALTER TABLE … ADD COLUMN … VIRTUAL` 로 한 번 붙인다**(`PRAGMA table_xinfo` 로
있는지 본다). 붙이지 못하면 경고만 남기고 파이프라인은 돈다 — 다시 만들기만 쉰다. 식을 바꾸면 운영 DB 의 컬럼 · 인덱스를
지우고 다시 붙여야 한다(생성 컬럼의 식은 ALTER 로 고칠 수 없다).

`signal_snapshots`가 없어도 파이프라인은 죽지 않지만 **소스측 에스컬레이션 대조가
동작하지 않는다.**

**첫 실행 순서**: Actions 탭에서 워크플로 활성화(`argus-fast.yml` 5분 ·
`argus.yml` 시간별) → Settings → Pages → Source 를 `GitHub Actions` 로 →
Argus Maintenance 에서 `package-index`·`rule-index`를 한 번씩 수동 실행 →
`backfill-exploited` 로 현재 악용 중인 CVE를 채운다(§3).

**옛 행 보정**: `backfill-cvss` 를 `dry_run` 체크한 채 한 번 돌려 상향 건수와 등급
이동을 로그로 확인한 뒤, 체크를 풀고 다시 돌린다. 한 회차 `BACKFILL_CVSS_LIMIT` 건(기본값은 코드)이고 남으면 다시
돌리면 이어서 처리한다 — 다 채우면 대상이 0 이 되어 더 돌릴 일이 없다.
NVD 조회가 붙어 있으므로 **`NVD_API_KEY` 를 먼저 넣는 게 좋다**(무료, NIST 발급).
키가 없으면 건당 수 초라 한 회차에 다 못 끝낼 수 있다(실측 기록 2026-09-01).

---

## 12. 제품 수명주기 (`src/update_lifecycle.py`, `docs/js/lifecycle.js`)

EOL 은 **위험도가 아니라 upstream 지원 여부**다. CVSS·EPSS·티어와 합산하지 않고 알림·정렬에도
쓰지 않는다. 배지도 위협 신호(채운 배지)와 구분되는 청록 단색 외곽선이다 — 색 단계는 dataviz
검증기로 라이트·다크 모두 통과시킨 서열 램프다.

```
endoflife.date API v1 /products/full (요청 한 번)
  ├→ data/lifecycle_products.json 의 추적 제품만 → 정규화 · 검증 → data/lifecycle.json
  │    → 배포 때 src/build_context.js 가 CVE 영향 제품과 미리 연결 → docs/data/cve-context.json (§13)
  │    → 브라우저는 입력 지문이 맞으면 그 연결을 쓰고, 아니면 같은 lifecycle.js 로 직접 연결 (CVE 별 메모)
  └→ 제품 전부 → 같은 정규화 · 검증 → data/lifecycle_catalog.json (제품 수명주기 화면만 쓴다 · CVE 와 잇지 않는다)
  → 두 파일 모두 내용이 바뀐 날만 커밋 · 배포 때 fetch_published.seed 가 docs/data/ 로 복사
```

**브라우저는 endoflife.date 를 부르지 않는다.** API v1 을 쓰는 이유: CPE·PURL 식별자, 단계 이름
(labels), 원출처 정책 링크가 v1 에만 있고 v0 은 폐기 예정이다. `schema_version` 메이저가 1 이
아니면 읽지 않는다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **upstream 에 없는 값은 null 로 둔다.** 날짜를 만들거나 다른 필드에서 끌어오지 않는다 | 없는 EOL 날짜가 생기고, 그 날짜로 '지원 중'·'EOL'이 단정된다 | test_lifecycle |
| **null 은 '지원 중'이 아니다.** EOL 여부를 알 수 없으면 UNKNOWN | 모르는 제품이 ACTIVE 로 보여 교체 검토에서 빠진다 | test_lifecycle · lifecycle.test |
| 상태는 **날짜가 있으면 날짜(당일 포함), 없으면 upstream 플래그**로 정한다. 수집 때 한 번, 브라우저가 오늘 기준으로 한 번 더 계산한다. Python·JS 는 같은 알고리즘이고 공유 표(`tests/fixtures/lifecycle_status_cases.json`)로 확인한다 | 수집일 기준 상태가 굳어 하루만 지나도 틀린다. 두 구현이 갈라지면 파일과 화면의 상태가 다르다 | test_lifecycle · lifecycle.test |
| 'Active 단계 이후 ~ EOL 이전'은 **upstream 단계 이름(`labels.eol`)이 security·extended 를 명시할 때만** SECURITY·EXTENDED. Maintenance Support·Debian LTS 처럼 명시가 없으면 UNKNOWN | 벤더 정책을 날짜로 추정하게 된다. 벤더 문서로 확인한 경우에만 `lifecycle_products.json` 의 `phase_status` 에 근거 URL 과 함께 채운다 | test_lifecycle · lifecycle.test |
| EOL 이후 확장 지원은 **제품에 확장 단계(`labels.eoes`)가 있고 그 릴리스가 대상(`isEoes` 가 bool)일 때만** EXTENDED | 확장 지원 대상이 아닌 릴리스(`isEoes=null`)가 EXTENDED 로 보인다 | test_lifecycle · lifecycle.test |
| 지원 종료·보안 지원 종료·확장 지원 종료·EOL 을 섞지 않는다. `security_support_end` 는 **보안 지원 단계가 명시된 제품에서만** 채운다 | 단계가 하나뿐인 제품의 EOL 이 '보안 지원 종료'로 이중 표기된다 | test_lifecycle · lifecycle.test |
| 연결이 불확실하면 **연결하지 않는다** — 이름이 비슷하다는 이유로 잇지 않는다. 버전 문자열을 한 조각이라도 못 읽으면 그 제품은 사이클 없이 UNKNOWN | 틀린 EOL 이 붙는 것이 모르는 것보다 나쁘다. 열린 범위를 '전부'로 읽으면 무관한 사이클이 붙는다 | lifecycle.test |
| 배포판 패키지(deb·rpm·apk 등) PURL 로는 잇지 않는다 — 언어 생태계 패키지만 | 백포트 때문에 배포판 패키지 버전이 upstream 사이클과 다르다 | lifecycle.test |
| 모든 제품·릴리스에 `source_provider`·`source_url`·`fetched_at` 을 싣는다. 값이 그대로면 `fetched_at` 도 유지한다 | 출처·시점 없는 날짜는 검증할 수 없다. 매일 시각만 바뀌면 매일 커밋된다 | test_lifecycle |
| 요청은 `/products/full` **한 번**. 받지 못함 · 잘린 응답(`total` ≠ 받은 제품 수) · 이름 없는 제품 · 검증 실패 → **두 파일 모두 쓰지 않고 종료(1)**. 제품 하나에 문제(`isEol` 없음 · 날짜 형식 등)가 있으면 **그 제품만 직전 값을 이월**(직전 값이 없으면 제외). 추적 제품 20% 초과 · 전체 목록 20% 초과가 문제이거나 전체 목록이 직전보다 20% 넘게 줄면 → 쓰지 않고 종료 | 부분 결과가 완성본을 덮어 제품이 통째로 사라진다 | test_lifecycle |
| upstream 목록에 없는 제품은 **데이터를 만들지 않고** `unavailable` 로 남긴다 (현재 openssh) | 없는 제품의 수명주기를 지어내게 된다 | test_lifecycle · lifecycle.test |
| 숫자마다 단위를 적는다. 제품 수명주기 화면의 분류 줄 · '90일 안에 EOL' 버튼 · 검색 건수는 **제품 수**, 버전 표의 상태 배지(×N)와 90일 보기의 '버전 N개'는 **버전(사이클) 수**다. 대시보드 행렬의 'EOL 릴리스' 줄은 **CVE 수**다 | 단위가 다른 숫자를 같은 눈으로 읽게 된다 | — |
| **제품 수명주기 화면에는 CVE 를 싣지 않는다**(CVE 순 정렬 · 'CVE 가 연결된 것만' · 버전별 CVE 숫자 없음). CVE 와 잇는 것은 검증한 추적 제품(`lifecycle.json`)뿐이고 CVE 목록 · 상세 · 대시보드가 쓴다. 전체 목록(`lifecycle_catalog.json`)은 연결 · 사전 계산에 쓰지 않는다 | 전체 478개를 이름 · CPE 로 이으면 'IOS'가 Cisco IOS 와 Apple iOS 에 같이 걸리는 식으로 틀린 EOL 이 붙는다. CPE 가 정확히 같은 것만 이어도 버전 → 사이클 규칙은 제품마다 달라 추적 제품처럼 하나씩 확인해야 한다(실측 기록 2026-09-29) | ui.test |
| 전체 목록도 **같은 응답 · 같은 정규화**로 만들고 추적 제품의 `phase_status` 를 그대로 적용한다 — 두 파일의 날짜 · 상태가 같다(테스트가 대조) | CVE 상세와 제품 수명주기 화면이 같은 버전을 다른 상태로 보여 준다 | test_lifecycle |
| '90일 안에 EOL' = EOL 날짜가 **기준일 다음 날부터 90일 안**(1 ≤ D ≤ 90, `eolWithin(rel, '<=', 90)`). 오늘 EOL 인 버전은 이미 EOL 이다. 기준일은 보는 사람의 오늘(`lcToday`)이고 바뀌면 다시 센다 | 같은 버전이 'EOL'과 '곧 EOL'에 함께 잡힌다(2026-09-29 실측: Firefox 140 ESR · Mageia 9 · Claude Sonnet 4.5 가 그날 EOL) | lifecycle.test · dashboard.test |
| 전체 목록은 **화면에 쓰는 값만** 싣는다 — 빈 값 · `security_support_end`(EOL 또는 support_end 와 같은 날짜) · 식별자(CPE · PURL) · 제품 설명 · 아이콘은 빼고, 제품 · 출처 · 수집 시각은 제품 칸에 한 번 | 매일 커밋하는 파일이 커지고, 같은 날짜가 두 칸에 나뉘어 보인다 | test_lifecycle |
| CVE 스키마·CSV/JSON/STIX 내보내기에 수명주기 값을 싣지 않는다. 미리 계산한 연결은 **별도 파일** `cve-context.json` 에만 둔다 | 기존 소비자의 스키마가 바뀐다 | — |

**연결 순서** (`data/lifecycle_aliases.json` — 앞 단계에서 걸리면 멈춘다)

1. `overrides` — `vendor:product:version` 다음 `vendor:product` 수동 지정. 값 `null` 은 **연결 금지**(예: `f5:nginx_plus`)
2. CPE — endoflife.date `identifiers.cpe` 의 vendor:product
3. PURL — 언어 생태계 패키지만, OSV 수정 버전 기준
4. vendor+product — 제품 이름·라벨·별칭 일치 **그리고** 벤더 확인(CPE 벤더 ∪ `product_vendors`)
5. `patterns` — 제품명 정규식(`^…$` 필수). Windows 기능 업데이트는 `family` 로 에디션 사이클(-e·-w·-iot-lts…)까지

사이클은 영향 버전 문자열(`x 이전`·`x 이하`·`x (단일 버전)`)에서 읽고, **upstream 에 없는 사이클이면 잇지 않는다**.
키 정규화는 소문자 → `[a-z0-9.+]` 밖은 `_` → 앞뒤 `_`·`.` 제거.

**별칭을 고칠 때**: 틀린 연결은 `overrides` 에 `null` 로 막고, 빠진 연결은 키를 더한다. 정규식은
갱신기(Python `re`)가 검증하고 브라우저(JS)가 실행하므로 **양쪽에서 같은 뜻인 문법만** 쓴다.
Python 전용(`(?P<name>…)`·인라인 플래그 `(?i)`)은 검증을 통과하고 브라우저에서 그 규칙만 조용히
빠지며(연결 누락), JS 전용(`(?<name>…)`·가변 길이 lookbehind)은 갱신기가 오류로 멈춘다(데이터 갱신 중단).
고친 뒤 `node --test tests/lifecycle.test.js` 가 실제 별칭 파일로 돈다.

**제품 수명주기 화면** (`lifecycle-view.js` · `data/lifecycle_catalog.json`) — 화면을 처음 열 때 목록을 한 번 받고 CVE 데이터(`cves.json`)를
기다리지 않는다. 분류 9개(운영체제 → 서버 애플리케이션 → 데이터베이스 → 프로그래밍 언어 → 프레임워크 → 애플리케이션 → 클라우드 서비스 → 기기 →
표준. 새 분류가 생기면 뒤에 upstream 이름으로)는 평소 접혀 있고 제품 수 · 90일 안에 EOL 인 제품 수만 보인다. 펼치면 제품 이름 격자(이름순),
제품을 누르면 **그 칸이 있는 줄 바로 아래**에 버전 표가 열린다(한 번에 한 제품 · 화면 폭이 바뀌면 다시 자리 잡음 · 분류를 접으면 닫힘).
버전 표는 제품에 있는 단계만 칸으로 두고(기본 지원 종료 = `labels.eoas` · EOL · 확장 지원 종료 = `labels.eoes`), **EOL 이 아닌 버전을 먼저
10개까지**, 없으면 가장 최근 버전 하나를 보이고 나머지는 '지난 버전 N개 더 보기'. UNKNOWN 은 제조사 단계 이름을 함께 적는다.
**검색**은 단어마다 제품 이름 → 별칭 → 제조사 태그(통째로 같을 때만 — 'java' 가 `java-runtime` 태그가 붙은 서버 제품 100여 개에 걸리지 않게)
→ 버전(사이클 · 라벨 · 코드명) 순으로 보고, 숫자만 쓴 단어는 버전으로만 본다(22 → 22.04 · 22.10. 'k8s' 에 걸리지 않음). 맞는 분류만 펼치고,
제품이 하나면 표를 연다(같은 검색어에서 닫으면 다시 열지 않는다). **'90일 안에 EOL'** 버튼은 해당 제품만 남은 날이 적은 순으로 두고 칸마다
가장 가까운 버전 · EOL 날짜 · D-일수를 적는다. 목록을 못 받으면 안내와 '다시 불러오기'를 둔다. 색만으로 구분하지 않는다(D-일수를 글자로).

**검색**: `lifecycle:eol|active|security|extended|unknown` — 영향 릴리스 중 **하나라도** 그 상태면 걸린다.
`security` 는 `security-support`·`security_support`, `extended` 는 `extended-support`·`extended_support` 로도 쓴다.
`unknown` 은 알려진 상태가 **하나도 없는** CVE(추적 밖 제품 포함) — §13 의 `unknown:eol`(EOL 여부를 **단정할 수 없는**
CVE)과 다르다. `eol:<30d|<90d|<180d` — EOL 이 **오늘 이후**이고 그 일수 미만 남은 릴리스가 있으면 걸린다(이미 EOL 인
것·날짜 없는 것은 제외). `release:<제품>/<사이클>`(예: `release:nginx/1.24`) — 그 릴리스에 **사이클까지** 연결된 CVE.
기존 문법과 AND 로 묶인다. 잘못된 값(`lifecycle:bogus`·`eol:abc`·`release:windows`)은 아무것도 통과시키지 않는다.

**연결하지 않는 것 (의도)**: 'Windows 11 22H3'처럼 upstream 에 없는 이름, 서비스팩 표기가 없는
'Windows 7'·'Windows Server 2008'(RTM/SP 를 가를 수 없음), RHEL EUS·AUS·E4S 등 부가 구독 스트림,
리눅스 커널 CNA 의 git 커밋 범위. **알려진 한계**: NVD 로 채운 행은 CPE 의 첫 버전만 남아 있고,
하한이 열린 범위('x 이전')는 그보다 오래된 사이클 전부를 잇는다. PURL 단계는 현재 연결 0건이다.

**운영**: `update-lifecycle.yml` — 매일 02:47 UTC + 수동 실행, `argus-pipeline` 동시성 그룹 공유.
테스트(`tests/` 가 있을 때만) → 갱신(요청 한 번으로 두 파일) → 바뀐 파일만 커밋·push → 배포본 이월 → CVE 맥락 사전 계산(§13, 실패해도 계속) →
Pages 배포(수동 실행은 바뀐 게 없어도 배포). 브랜치 보호로 봇 push 가 막히면 커밋 단계에서 멈추고, 사이트는
마지막으로 커밋된 사본을 계속 쓴다.

---

## 13. CVE 맥락 — 신호 · 상관 · 근거 (`docs/js/context.js`, `src/build_context.js`)

출처별로 흩어진 사실을 **CVE 하나를 중심으로** 묶는다. CVE 화면 하나에서 "실제 악용 근거가 있나 · 공개
exploit 이 있나 · 자동화되나 · 랜섬웨어에 쓰였나 · 영향 릴리스가 EOL 인가 · 수정 버전이 있나 · 탐지 룰이 있나 ·
각각 어느 출처가 말하나"에 답하는 것이 목적이다. **점수를 만들지 않는다** — 사실을 나란히 놓을 뿐 합산·가중하지 않는다.

```
원본     cves.json · stats.json · cve-products.json · cve-packages.json · lifecycle.json · lifecycle_aliases.json
         + cve-facts.json(export — 원문 제목·설명 · CNA · 제품 출처) + cve-evidence.json(CI — KEV 등재일·필요 조치 · EDB · MSF)
  → 정규화  lifecycle.js   영향 제품 항목 → endoflife.date 제품·사이클 (항목마다 연결 방법 via · 키 · 근거)
  → 파생    context.js     신호 10종 yes/no/unknown · 상관 10종 · 출처 간 불일치 · 출처별 근거 행 · 집계 · 품질 점검
  → 엔티티  entities.js    CVE → 제품 → 사이클 · CVE → 증거 → 출처 · 신호 ← 근거 (판정은 context.js 그대로, 여기는 잇기만)
  → 뷰 모델 viewmodel.js   화면에 그릴 값(목록 행 · KPI · 상관 · 행렬 · 최근 · 출처 목록) — HTML 은 만들지 않는다
  → 화면    cve-dashboard.js(라우팅 · 목록 · 검색 · URL · 테마) · dashboard-view.js · cve-detail.js · lifecycle-view.js · sources-view.js
```

`lifecycle.js` · `context.js` · `entities.js` · `viewmodel.js` 는 브라우저와 CI(Node)가 **같은 파일**을 쓴다(UMD).
판정 규칙을 두 번 구현하지 않는다. 원본 필드 이름(`is_kev` · `has_metasploit_module` …)은 이 네 파일만 안다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **점수를 합산하지 않는다.** CVSS · EPSS · KEV · EOL 을 한 숫자로 만들지 않는다. 목록 기본 정렬은 CVE 번호순이다(§6) | 서로 다른 질문(심각도 · 예측 · 관측 · 지원 상태)의 답이 한 숫자에 섞여, 왜 높은지 설명할 수 없다 | — |
| 판정은 **yes · no · unknown** 셋 중 하나. 출처가 '아니다'라고 **말한 것만** no, 근거가 없으면 unknown | 모르는 것이 '없음'으로 보여 위험이 낮게 읽힌다(§4 `unknown` 규칙과 같은 선) | context.test |
| 상관은 **두 사실이 모두 yes** 일 때만 만든다. `!` 는 명시적 no 만(unknown 은 해당 없음) | 모름이 섞인 조합이 '둘 다 해당'으로 세진다 | context.test |
| 신호·상관의 정의는 `SIGNALS` · `CORRELATIONS` 표 **한 곳**에 두고 검색어 · 대시보드 · 상세 · CI 가 그 표를 읽는다 | 같은 이름의 숫자가 화면마다 달라진다 | context.test · dashboard.test |
| **대시보드 숫자 = 누른 뒤 열리는 목록 건수.** 카드마다 검색어를 갖고 `goToQuery` 로 연다 | 요약과 목록이 달라 어느 쪽도 믿을 수 없다. 테스트와 실데이터 대조(아래 실측)로 확인한다 | dashboard.test |
| **파생 값은 원본 행에 섞지 않는다.** cves.json 스키마 · CSV/JSON/STIX 는 그대로, 사전 계산은 별도 파일 | 기존 소비자의 스키마가 바뀐다. 출처 사실과 Argus 파생이 구분되지 않는다 | — |
| **AI 분석(`analysis`)은 읽지 않는다.** 상세의 맨 끝 별도 칸에 'AI 생성 · 참고용'으로만 둔다 | 모델이 쓴 문장이 사실·판정처럼 읽힌다 | entities.test |
| 'Argus 알림 등급'(티어)은 상세 머리글에만, `risk.py` 파생임을 밝혀 적는다 | 파생 등급이 출처가 준 값처럼 읽힌다 | — |
| EOL 은 심각도가 아니고, EPSS 는 악용이 아니고, PoC 공개는 공격이 아니다 — 정의와 화면 문구에 그대로 적는다 | '예측'·'공개'·'지원 종료'가 '악용 중'으로 읽힌다 | — |
| **출처가 서로 다른 말을 하면 어느 쪽도 지우지 않고 '출처 간 불일치'로 보인다** (`CONFLICTS`) — 판단 규칙을 함께 적는다 | 한쪽만 남기면 다른 출처를 본 사람이 화면을 틀렸다고 읽는다. 조용히 고르면 왜 그 값인지 설명할 수 없다 | context.test · dashboard.test |
| **화면의 제목 · 요약이 원문인지 AI 가 만든 것인지 표시한다** (`cve-facts.json` 의 `o` — 없으면 한국어 여부로만 '원문 아님') | 제목 · 2줄 요약은 Gemma 번역 · 요약이다. 표시가 없으면 AI 문장이 출처 사실로 읽힌다. 원문은 상세 '기술 정보'에 따로 둔다 | entities.test |
| **AI 는 사실 칸을 만들지 않는다** — CVSS · EPSS · KEV · CVE ID · 영향 버전 · EOL · 수정 버전 · 출처 · 근거는 전부 출처 파일에서만 | AI 분석 글 속 버전(예: 'x.y 이상으로 업데이트')이 조치 칸의 사실처럼 읽힌다. 상세 AI 칸 머리에 'AI 생성 · 추정'과 이 규칙을 적는다 | entities.test |

**신호 10종** (`SIGNALS`)

| 코드 | 검색 키 | yes | no | unknown |
|:---|:---|:---|:---|:---|
| `EXPLOITATION_CONFIRMED` | `kev` · `exploited` | CISA KEV · VulnCheck KEV · SSVC Exploitation=active 중 하나 | 셋 다 아님 | — |
| `CISA_KEV` | `cisa-kev` | CISA KEV 등재 | 미등재 | — |
| `PUBLIC_EXPLOIT` | `exploit` | Exploit-DB · Metasploit · PoC-in-GitHub 중 하나 (nuclei · SSVC poc 는 넣지 않는다) | 셋 다 없음 | — |
| `AUTOMATABLE` | `auto` | SSVC Automatable=yes | SSVC Automatable=no | SSVC 판정 없음 |
| `RANSOMWARE` | `ransom` | KEV knownRansomwareCampaignUse=Known | **없다** — 출처가 '아니다'를 주지 않는다 | KEV 의 Unknown · KEV 미등재 |
| `EOL_AFFECTED` | `eol` | 영향 릴리스 중 하나라도 오늘 기준 EOL | **모든** 영향 항목이 사이클까지 연결되고 상태가 알려졌는데 EOL 없음 | 그 밖 전부(사유 표기) |
| `PATCH_AVAILABLE` | `patch` · `patched` | OSV 에 수정 버전 1개 이상 | OSV 기록은 있는데 수정 버전 없음 | OSV 기록 없음 |
| `PUBLIC_DETECTION` | `detection` | Sigma · Snort · Suricata · Splunk · YARA 룰 중 하나 (nuclei 점검 템플릿은 넣지 않는다) | 없음 (nuclei 만 있는 것 포함) | 룰이 있다고만 기록되고 어떤 룰인지 없음 (`rules_unlisted`) |
| `HIGH_EPSS` | `high-epss` | 백분위 ≥ 0.95 (백분위가 없으면 확률 ≥ 9.3% — `risk.py` 와 같은 기준) | 그 미만 | 미채점(확률·백분위 모두 0) |
| `CRITICAL_CVSS` | `critical` | CVSS ≥ 9.0 | 9.0 미만 | 점수 없음(0) |

nuclei 는 대상에 요청을 보내는 **점검 템플릿**이라 공개 exploit 이 아니고 탐지 룰도 아니다 — 탐지 룰 칸(룰 목록 · 근거)에
함께 싣되 탐지 룰로 세지 않고 '점검 템플릿'으로 적는다(결정 기록 2026-11-23 '필터 정리', 검색은 `has:nuclei`). 엔진별 검색어
`has:snort` · `has:suricata` · `has:sigma` · `has:yara` · `has:splunk` 은 `CTX.RULE_FAMILIES` 를 쓴다.
EXPLOITATION_CONFIRMED 는 VulnCheck KEV 를 포함하므로 CISA KEV 보다 넓다(실측 기록 2026-09-27).

EOL 의 no 는 **항목 단위**로 확인한다. `reduceMatch` 는 사이클이 하나라도 이어진 제품을 '사이클 특정 불가' 목록에서 빼지만
(표시가 겹치지 않게), 뺀 항목은 `partial` 에 남기고 그것이 있으면 no 가 아니라 unknown 이다 — 버전을 못 읽은 그 항목이
EOL 사이클일 수 있다. 실데이터 CVE-2019-10098 이 이 경우다(Apache HTTP Server 항목 중 하나의 버전이 '정보 없음').

**미확인의 사유** (`REASON` — 상세의 위협 신호 칩(툴팁)과 수명주기 칸에 그대로 적는다): `cvss_unscored` · `epss_unscored` ·
`ssvc_missing` · `kev_unknown` · `not_in_kev` · `no_osv_record` · `no_affected` · `untracked`(추적 밖 제품 포함) ·
`unresolved`(제품은 찾았지만 사이클을 특정 못 함) · `status_unknown`(upstream 이 단계를 명시하지 않음) · `lifecycle_unloaded`.

**상관 10종** (`CORRELATIONS` — 대시보드 카드 = `corr:<코드>` = 아래 검색어)

| 코드 | 조건 | 카드 검색어 |
|:---|:---|:---|
| `KEV_EOL` | CISA KEV × EOL 릴리스 | `has:cisa-kev lifecycle:eol` |
| `KEV_PUBLIC_EXPLOIT` | CISA KEV × 공개 exploit | `has:cisa-kev has:exploit` |
| `KEV_AUTOMATABLE` | CISA KEV × SSVC 자동화 가능 | `has:cisa-kev has:auto` |
| `KEV_RANSOMWARE` | CISA KEV × 랜섬웨어 Known | `has:cisa-kev has:ransom` |
| `HIGH_EPSS_KEV` | EPSS 상위 5% × CISA KEV | `has:high-epss has:cisa-kev` |
| `CRITICAL_PUBLIC_EXPLOIT` | CVSS 9+ × 공개 exploit | `cvss:>=9 has:exploit` |
| `CRITICAL_EOL` | CVSS 9+ × EOL 릴리스 | `cvss:>=9 lifecycle:eol` |
| `PATCH_EXPLOITED` | 수정 버전 × 악용 근거 | `has:patch has:kev` |
| `EXPLOIT_NO_FIX` | 공개 exploit × OSV 수정 기록 **없음(명시)** | `has:exploit no:patch` |
| `EOL_NO_FIX` | EOL 릴리스 × OSV 수정 기록 **없음(명시)** | `lifecycle:eol no:patch` |

카드의 분모(`correlation_scope`)는 '첫 사실이 yes 이고 둘째 사실을 알 수 있는 CVE 수'다. 둘째 사실이 no 를 주지
않는 신호(랜섬웨어)면 비율이 늘 100% 가 되므로 비율 대신 '나머지는 미확인'이라 적는다. 분모가 첫 신호 전체와 같으면
'CISA KEV 중 62%', 아니면 '판정된 176건 중 97%'처럼 분모를 밝힌다.

**엔티티 · 관계** (`entities.js` `buildEntities`) — CVE 하나를 중심으로 이어 둔다.

```
CVE ─affects─────────▶ Product ─has_lifecycle_context─▶ Cycle   (연결 방법 via · 키 · 상태 · 사유)
CVE ─supported_by────▶ Evidence ─provided_by─▶ Source
CVE ─remediated_by───▶ Remediation   (OSV 수정 버전 · 레코드의 영향 없음 시작 버전 · KEV 필요 조치)
CVE ─scored_by───────▶ Score         (CVSS 버전별 · EPSS)          CVE ─described_by─▶ Text (화면 글 · 원문)
Signal(context.js 판정) ─derived_from─▶ Evidence · Score · Cycle    Correlation ─composed_of─▶ Signal
```

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **증거 유형과 출처를 섞지 않는다.** 증거(악용 근거 · 공개 exploit · 자동화 · 랜섬웨어 · 탐지 · 조치 · 수명주기)마다 출처 엔티티(`SOURCES`)를 따로 단다 | '출처 = 판정'으로 읽혀 SSVC 판정과 KEV 등재가 같은 무게로 보인다 | entities.test |
| 증거마다 **유형 · 출처 · 상태(있음/없음/미확인/참고) · 값 · 연결 기준 · 출처 날짜 · 수집 시각 · 링크**를 둔다(상세 '출처별 근거' 표) | 어떤 사실을 어디서 무엇으로 이었는지 확인할 수 없다 | entities.test |
| **원 출처 날짜는 출처가 준 것만.** KEV 등재일 · Exploit-DB 공개일(가장 이른 항목)은 `cve-evidence.json` 에서, 없으면 '-'. Metasploit `DisclosureDate` 는 **취약점** 공개일이라 모듈 공개일 칸에 넣지 않는다 | 모듈 공개일로 읽으면 무기화 시점을 몇 년 앞당겨 부른다 | entities.test · evidence.test |
| 'Argus 확인'은 그 값을 담은 **파일의 생성 시각**이다(cves.json · cve-evidence.json · endoflife.date 수집) — 신호별 첫 관측 시각이 아니다 | 파일 시각을 '처음 본 시각'으로 읽게 된다 | — |
| 신호가 있음이면 근거(`supportedBy`)가 엔티티 안의 증거 · 점수 · 사이클 id 를 가리키고, 있음이 아니면 근거를 달지 않는다. 모름은 사유(`REASON`)가 있다 | 근거 없는 '있음'이나 사유 없는 '미확인'이 화면에 나간다 | entities.test |
| 영향 버전은 경계가 **버전 모양일 때만** 범위(`a ≤ v < b`)로 다시 쓴다. 'unspecified' · 'n/a' · 커널 git 커밋 해시(숫자로 시작하는 것 포함)는 레코드 문구 그대로 | 해시나 설명문을 버전으로 읽어 엉뚱한 범위가 생긴다(실측 Log4Shell 의 '2.0-beta9 부터 log4j-core* 이전') | entities.test |
| '영향 없음 시작 버전'('… 이전'의 상한)은 **수정 버전이라 부르지 않는다** — 레코드가 '이 버전부터 영향 없음'이라 적은 값이다 | CNA 가 '수정'이라 적지 않은 값을 패치 버전으로 단정하게 된다 | — |
| 참고 링크의 '패치 · 권고 · exploit · 이슈' 구분은 **URL 모양으로만** 나눈 Argus 규칙이다 — 원 레코드의 태그가 아니라고 화면에 적는다 | 추정 분류가 출처 태그로 읽힌다 | — |

**출처 간 차이 3종** (`CONFLICTS` — 검색 `conflict:<키>` · `conflict:any` · `has:conflict`, 목록 CVSS 칸의 ⚠, 상세 '확인된 위협 신호'의 '출처 간 차이' 줄과 관련 신호의 '자세히' 칸, CVSS 버전 차이는 머리글 수치 칸 · 기술 정보)

| 코드 | 키 | 조건 | 판단 규칙 (화면에 함께 적는다) |
|:---|:---|:---|:---|
| `EXPLOITATION_SSVC` | `exploitation` | CISA KEV · VulnCheck KEV 등재인데 SSVC Exploitation 이 active 가 아님 | 한 출처라도 악용을 보고하면 악용 근거 있음. SSVC 판정 시점은 수집되지 않아 어느 쪽이 최신인지 모른다 |
| `EXPLOIT_SSVC` | `exploit` | SSVC Exploitation=none 인데 Exploit-DB · Metasploit · PoC 목록에 있음 | 공개 목록에 있으면 공개 exploit 있음. SSVC 판정 뒤에 공개됐을 수 있다 |
| `CVSS_VERSIONS` | `cvss` | CVSS 버전(4.0 · 3.x)마다 심각도 구간이 다름(0점 제외) | 대표값은 가장 높은 점수(동점이면 4.0 → 3.1 → 3.0) — 수집 파이프라인 규칙. 다른 버전 점수도 함께 보인다 |

**검색 문법 전체** — 공백으로 끊어 토큰마다 AND, 필드 이름·값은 대소문자 무시.

| 문법 | 뜻 |
|:---|:---|
| 낱말 | ID · 제목 · 설명 · 영향 벤더/제품/버전 · OSV 패키지명 부분 일치 |
| `cvss:>=9` · `cvss:<4` · `cvss:=9.8` | CVSS 기본 점수 (`>=` `<=` `>` `<` `=`) |
| `epss:>=10` | 악용 확률 **퍼센트** 단위(`10` = 10%). 상위 5% 는 `has:high-epss` |
| `tier:t0`~`t3` · `vendor:` · `product:` · `cwe:79` | 기존 그대로 |
| `has:<키>` | 아래 두 부류. **모르는 값은 아무것도 통과시키지 않고** 조건 줄에 '지원하지 않는 조건'으로 알린다(옛 코드는 전부 통과시켰다) |
| `no:<신호 키>` · `unknown:<신호 키>` | 신호 표의 키만 받는다 — 출처가 '아니다'라고 한 것 / 알 수 없는 것 |
| `corr:<코드>` | 상관 코드(`corr:kev_eol` · `corr:kev-eol`) |
| `lifecycle:` · `eol:<30d` · `release:<제품>/<사이클>` | §12 |
| `conflict:exploitation` · `conflict:exploit` · `conflict:cvss` · `conflict:any` | 출처 간 불일치(위 표) |
| `recent:24h` · `recent:7d` | Argus 시각(`date` = 알림 · CVE 레코드 갱신 중 늦은 것)이 export 시각(`stats.generated_at`) 기준 그 안인 것 — KPI '24시간 알림·갱신'과 같은 규칙 |
| `sev:critical` · `published:7d` · `kev:7d` · `due:3d` | 심각도 · CVE 공개일 · KEV 등재일 · KEV 미 연방기관 기한 — §6-5 '날짜 검색어' |

`has:` 값의 두 부류:

- **출처 하나 · 엔진 계열** (`HAS_SOURCE`, 판단 모듈 없이 행 값으로 — 엔진 계열 · `conflict` 만 판단 모듈이 있어야 한다):
  `kev`(= 악용 근거, CISA KEV · VulnCheck · SSVC active) · `cisa-kev` · `vulncheck-kev` · `ssvc-active` · `metasploit` · `edb` ·
  `poc` · `nuclei`(점검 템플릿 — 룰 색인에만 있는 것 포함) · `auto` · `ai`(AI 발견) · `ransom` ·
  `weaponized`(Metasploit ∪ Exploit-DB — KPI '무기화') · `conflict`(출처 간 불일치가 하나라도 있음) ·
  `snort` · `suricata` · `sigma` · `yara` · `splunk`(탐지 룰 엔진 계열, 판은 나누지 않는다)
- **파생 신호**: 신호 표의 나머지 키(`exploit` · `eol` · `patch` · `detection` · `high-epss` · `critical` · `exploited` · `automatable`)

예전 값 `msf`(Metasploit · Exploit-DB · nuclei — 옛 '무기화' 칩) · `rules`(룰 색인 — 실제로는 nuclei 도 담아 `detection` 과 같았다) ·
`patched`(= `patch`)는 결정 기록 2026-11-23 '필터 정리'에서 지웠다. `has:` · `no:` · `unknown:` 에 없는 값을 쓰면 조건 줄에
'지원하지 않는 조건'으로 알린다.
**`lifecycle:unknown` 과 `unknown:eol` 은 다르다**: 앞은 알려진 상태가 **하나도 없는** CVE, 뒤는 EOL 인지 **단정할 수
없는** CVE다. ACTIVE 릴리스 하나 + 추적 밖 제품 하나인 CVE 는 `lifecycle:active` 이면서 `unknown:eol` 이다.

**화면 구조와 URL** — 왼쪽 사이드바(대시보드 · CVE 목록 · 제품 수명주기 · 데이터 출처. 1280px 미만은 서랍, 그 이상은 아이콘만으로 접을 수
있음) · 위쪽 전역 검색(`/` 로 바로 입력, 목록 밖에서는 미리보기) · 테마 버튼. 화면마다 '설명' 버튼이 설명 카드를 연다.

| 화면 | 담는 것 |
|:---|:---|
| 대시보드 | KPI 6칸(§6, 숫자 아래 변화) → 최근 동향 카드 3장(§6) → 신호 조합 2/3(상관 10 — 한 줄에 조합 · 막대 · 건수 · 비율) · 30일 CVE 공개 1/3(공개일별 건수 한 계열 선, 마우스를 올리면 심각도 내역, '표로 보기' = 7칸 모두 · 높이 고정(약 11일) · 머리글 고정 스크롤) · 접어 둔 칸: 전체 조합 표(9×9 반쪽, 칸 = 두 신호 모두 있음 건수, 줄/칸 머리 = 그 신호 전체) · 많이 겹치는 조합 · 심각도 분포 · 영향 제품 순위 · 최근 공개 CVE |
| CVE 목록 | 검색줄(필드·값 자동완성) · 정렬 고르기 · 내보내기 메뉴 · 조건 줄 세 줄(심각도 / 조건 칩 10개 — 늘 모두 펼침, 칩에 숫자 없음 / CVSS · EPSS · 필터 버튼) · 표 5칸(CVE·알림 · 요약·영향 제품 · CVSS·EPSS · 위협 신호 · 탐지·수정, 결정 기록 2026-09-29 '화면 개편 3차') — 1000px 이하는 카드. 알림 등급 정렬이면 등급 구분 줄. 행은 키보드(Enter · Space · ↑ ↓, 구분 줄은 건너뜀)로도 연다. 1200px 이상은 오른쪽에 상세(나란히 보기 — 조건 줄도 넓은 목록과 같은 세 줄) |
| CVE 상세 | 머리글(ID · 심각도 · Argus 등급(누르면 근거) · 제목과 옆에 취약점 유형 · 요약과 그 출처 표시 · 수치 칸: CVSS · EPSS · 공개일 · KEV 등재일(며칠 전) · 영향 제품 · 취약점 유형(이름 · 한 줄 풀이 · CWE 번호)) → 확인된 위협 신호(있음만 한 줄씩 · '자세히'를 누르면 그 줄 아래에 그 신호의 출처 표만(한 번에 하나, 탐지 룰은 룰마다 한 줄 · 본문 · 원문 링크) · 신호 조합 · 출처 간 차이 · 없음/미확인 칩(누르면 같은 칸, EOL · 수정 버전은 그 칸으로), 결정 기록 2026-09-30 '화면 개편 5차') → 조치(KEV 필요 조치 · 미 연방기관 기한) · 영향 제품(좁으면 제품마다 세 줄) → 접어 둔 칸: 수명주기 상세 · 출처별 근거 · 기술 정보(원문 · CNA · CWE · 벡터 · 참고 링크) · AI 분석. 위에 돌아가기 · 이전 · 다음 · 위치(범위 · n / 전체) |
| 제품 수명주기 | endoflife.date 전체 목록(§12): 검색 · '90일 안에 EOL' 버튼 · 분류 9개(평소 접힘) → 제품 이름 격자 → 누른 제품의 버전 표(EOL 이 아닌 버전 먼저). CVE 는 싣지 않는다 |
| 데이터 출처 | 외부 출처 18곳을 4묶음('취약점 정보' · '악용 · 위험 신호' · '공개 탐지 룰' · '제품 수명주기')으로 한 표에: 출처 · 주는 정보 · 기록 있는 CVE · 예약 주기 · 이용 조건(라이선스 이름 · 전문 링크 · 지킬 조건). NVD 는 CVE 레코드 행에 합친다. CWE 행의 건수는 CWE 번호가 MITRE 목록(약점 · 분류)에 있는 CVE 이고, 예약 없이 새 판이 나오면 손으로 갱신한다('수동'). 표 아래 약관 원문(CVE Usage · CWE 이용약관 · ET Open BSD). **출처별 이용 조건은 이 화면 한 곳에만**(§9-1). 신호별 확인 현황 · 출처 간 차이 · 데이터 범위와 점검 · 파일 이름과 생성 시각은 싣지 않는다 — 미확인 사유와 출처 간 차이는 CVE 상세와 검색어(`unknown:<키>` · `conflict:<키>`)에 있고, 품질 점검은 CI 로그(`build_context.js`)와 테스트가 맡는다. 예약 주기는 Argus 가 원본을 다시 받도록 걸어 둔 yml 예약 · 캐시 수명이다(CVE 레코드 · SSVC 5분마다, KEV · PoC 매시, VulnCheck · EPSS · AI 발견 6시간마다, Exploit-DB · Metasploit · nuclei 매일, 탐지 룰 · OSV 매주, 수명주기 매일). 표 아래에 'GitHub 부하로 늦게 시작하거나 건너뛸 수 있어 실제 간격은 더 길다 · 반영 시각은 기준 시각'을 적는다(실측 기록 2026-09-29). 출처마다 받은 시각이 기록된 곳은 KEV · Exploit-DB · Metasploit 뿐이라, 파일 생성 시각을 출처의 갱신 시각처럼 적지 않는다 |

URL 은 `?view=cves|lifecycle|sources`(대시보드는 생략) · `?q=`(목록 맥락일 때만) · `?cve=`(상세) · `full=1`(넓은 화면에서 목록 맥락의
상세를 한 화면으로). `view=cves` 에 `cve` 가 있으면 넓은 화면에서는 나란히 보기, 좁은 화면에서는 상세 한 화면으로 연다. `view` · `q` 는
**들어오기 전 화면**을 남긴다(`?view=cves&q=has:kev&cve=…`) — 닫으면(← 돌아가기 · ✕ · Esc · 뒤로 가기) 그 화면으로 돌아간다.
기록을 남기는 조작과 남기지 않는 조작은 결정 기록 2026-09-28 '화면 개편 2차'의 방문 기록. 주소 · 뒤로 가기로 연 것은 기록을 새로 만들지 않는다. '링크 복사'는
`?cve=<ID>` 만 담고, 그 링크로 연 상세는 이전 · 다음이 없다(목록 맥락이 없으므로). 추적 목록(90일)에 없는 CVE 는 없다고 알리고
CVE 레코드 링크를 준다. 대시보드 · 출처에서 숫자를 누르면 다른 필터를 풀고 그 검색어로 목록을 연다(§6-5 `goToQuery`).

**테마** — 기본은 OS 설정을 따르고(다크가 기본값), 버튼은 시스템 → 라이트 → 다크 순으로 바꾼다. 고른 값은 `localStorage`
(`argus-theme`)에 두고 그리기 전에 적용한다(깜빡임 방지). 저장이 막힌 브라우저에서도 그 화면에는 적용된다.
라이트 토큰은 두 곳(`@media (prefers-color-scheme: light)` 의 `:root:not([data-theme="dark"])` · `:root[data-theme="light"]`)에
똑같이 두고 `tests/ui.test.js` 가 같은지 확인한다.

**색** — 빨강은 **악용 근거에만** 쓴다(`--g-exploit`). 공개 exploit 은 보라(`--g-weapon`), 자동화는 녹색(`--g-auto`), 수명주기는
§12 의 청록 램프. 새로 만든 요약 요소(상관 목록 ·
조건 칩 · KPI 레일)에서 심각도는 무채색으로 두고, 심각도 배지 · 목록의 심각도 레일에만 기존 관례 색을 남겼다. 위협 3색은 dataviz
검증기(범주형, 모든 쌍)로 확인했다 — 다크 CVD ΔE 6.5 · 라이트 6.9 로 6–8 구간이라 **칩마다 문자 라벨이 필수**다(색만으로 구분하지 않는다).
차트는 한 계열(범주형 1번 파랑 `--viz-1` — 다크 대비 4.98:1 · 라이트 4.42:1. 추이는 선 · 면, 신호 조합 · 분포는 막대)과 행렬의 순차 램프(`--seq-1…5`, 파랑 한 색조 · 명도 단조 ·
인접 ΔL ≥ 0.06, 다크는 기준을 뒤집어 많을수록 밝게)다. 행렬 칸에는 **늘 실제 건수를 적고** 글자색을 칸마다 정해 대비 4.5:1 이상을 지킨다
(가장 옅은 칸은 표면과 대비가 낮아도 된다 — 순차 램프의 '0 에 가까움'). 심각도 5색은 검증기에서 인접 Critical↔High 가 일반 시각 ΔE 13.7 로
떨어져 누적 막대에 쓰지 않았다 — 추이는 한 계열이고, 심각도 내역은 마우스를 올린 칸의 도움말과 '표로 보기'로 준다.
버전별 등급 차이 · 곧 EOL 인 버전은 심각도 색과 따로 `--hot`(다크 #ffb4a8 · 라이트 #b42318, 표면 대비 10.7:1 · 6.6:1)으로 적는다.
KEV 의 미 연방기관 기한은 강조하지 않는다(거의 모든 KEV 가 이미 지나 빨간 글씨가 판단에 도움이 되지 않는다 — 결정 기록 2026-09-29 '화면 개편 3차'). 라이트에서 심각도 배지의 글자는
본문색으로 둔다(노랑 #ffd43b 글자는 흰 바탕 1.43:1). 흐린 글자(`--text-faint`)는 다크 #7d8899 · 라이트 #636e80 — 표면 3종 모두 4.45:1 이상.

**사전 계산 (`docs/data/cve-context.json`)** — 배포 워크플로 3곳(`argus.yml` · `maintenance.yml` · `update-lifecycle.yml`)이
배포본 이월 직후 `node src/build_context.js` 로 만든다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| 담는 것은 **비싼 조인(CVE별 수명주기 매핑) · 기준일 집계 · 품질 점검 · 입력 지문**뿐. CVE 별 신호는 싣지 않는다 | cves.json 필드에서 바로 나오는 값을 또 실으면 파일만 커지고 두 값이 어긋날 여지가 생긴다 | — |
| CI 결과는 **입력 지문이 지금 받은 파일과 같을 때만** 쓴다. 다르면 브라우저가 같은 모듈로 직접 계산한다 | 시간당 export 와 매일 수명주기 갱신이 서로 다른 때 배포되므로, 다른 판의 매핑이 섞이면 틀린 EOL 이 붙는다 | context.test |
| CVE 별 매핑도 한 건씩 되돌려 검증한다(`decodeMatch`) — 항목 수가 다르거나 사이클이 현재 데이터에 없으면 그 CVE 만 직접 계산 | 지문이 우연히 같아도 한 건의 오류가 화면에 나간다 | context.test |
| 사전 계산이 실패해도 **배포는 계속**한다(`continue-on-error`, 실패하면 파일을 쓰지 않음). 이월 목록(`fetch_published`)에 넣지 않는다 | 선택 기능 하나 때문에 시간당 배포가 멈춘다. 이월하면 쓸모없는 옛 판이 남는다 | — |
| 집계 기준일(`as_of`)은 CI 실행일(UTC)이다. 브라우저는 전체 데이터가 오면 **오늘(로컬)** 기준으로 다시 세고, 화면 머리에 어느 쪽 숫자인지 적는다 | EOL 은 날짜가 지나면 바뀌므로 어제 CI 숫자를 오늘 숫자로 읽게 된다 | dashboard.test |

**원 출처 날짜 (`docs/data/cve-evidence.json`)** — 같은 `build_context.js` 가 파이프라인이 받아 둔 원 출처 캐시(`.cache/rulesets` 의
`cisa-kev.json` · `exploitdb-files.csv` · `metasploit-modules.json`)에서 **추적 중인 CVE 만** 뽑는다. 수집 로직 · DB 스키마는 바꾸지 않았다.

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| KEV `dateAdded` · `dueDate` · `requiredAction` · `notes` · 항목명, Exploit-DB 항목(ID · 공개일 · 추가일 · 검증 · 유형 · 플랫폼, CVE 당 5개), Metasploit 모듈(이름 · 등급 · 취약점 공개일 · check 지원, 5개)만 싣는다. 원문 exploit 은 싣지 않는다 | 원문 재배포 조건(§9)을 어긴다 | evidence.test |
| CVE 를 찾는 규칙은 파이프라인(`src/fields.py` `CVE_RE`)과 같다 | 목록의 '있음' 표시와 증거 행이 어긋난다. 실측 KEV 1,728/1,728 · EDB 2,878/2,878 · MSF 3,190/3,190 일치 | evidence.test |
| 캐시가 있는 **시간별 배포(`argus.yml`)에서만** 새로 쓰고, 다른 배포(maintenance · update-lifecycle)는 **이월본을 그대로 둔다**(`fetch_published` 기본 목록에 있다). 캐시가 일부만 있으면 있는 출처만 담고 `sources` 에 적는다 | 캐시가 없는 배포가 빈 파일로 덮어 원 출처 날짜가 사라진다 | evidence.test |
| `cve-context.json` 과 달리 이월한다 — CVE ID 로만 찾는 사실이라 cves.json 판과 묶이지 않는다. 목록 플래그와 어긋나면 품질 점검이 '색인 시점이 다를 수 있음'으로 센다 | — | — |

**원문 (`docs/data/cve-facts.json`)** — export(`export_dashboard_data.py`)가 cves.json 과 같은 회차에 쓴다: CVE 마다 원문 제목 · 설명(4,000자까지) ·
발급 기관(CNA) · 제품 항목을 채운 출처(현재 'CISA KEV' 폴백만) · 화면 글의 출처 `o = [제목, 설명]`(`ai` Gemma 번역·요약 · `argus` Argus 문구 · `source` 원문).
상세를 처음 열 때 받는다(목록 · 대시보드는 쓰지 않는다). 목록 파일 · 알림 링크로 받았으면 이 파일(12MB) 대신 상세 조각에 실린 그 CVE 의 원문을 쓴다(아래 '화면용 파일').

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| cves.json 과 **같은 증분 병합**(`merge_facts` — 이번에 뽑은 행은 새 값, 나머지는 배포본, DB 에서 사라진 id 는 뺀다) | 증분 회차마다 원문이 사라지거나 지운 CVE 가 남는다 | test_export_facts |
| 배포본이 **없으면**(404 · 판 불일치) 그 회차를 전량 export 로 돌려 채운다. 배포본 **조회가 실패하면** 파일을 쓰지 않고 배포 단계가 배포본을 이월한다(`ARGUS_FRESH_FILES` 에 넣어 이번 회차에 쓴 파일만 이월에서 뺀다) | 일시 오류 한 번에 원문 파일이 이번 증분만 남은 반쪽으로 덮인다 | test_export_facts |
| 원문 파일이 없거나 이 CVE 가 없으면 상세는 '받는 중 · 받지 못함 · 아직 없음'을 구분해 적고, 화면 글의 출처는 한국어 여부로만 '원문 아님'이라 적는다 | 모르는 것을 원문이라 부르게 된다 | — |

**화면용 파일 (5차 휴대폰 속도, 2026-11)** — 같은 `build_context.js` 가 사전 계산 뒤에 만든다: 목록 파일 `cves-list.json` ·
목록용 패키지 `cve-packages-list.json` · 상세 조각 `detail/000.json`~`511.json`. `cves.json` · `cve-packages.json` · `cve-facts.json` 전체 파일은
그대로 둔다(export 증분 병합 · 이 스크립트 · 품질 점검 · JSON 전체가 필요한 사람이 쓴다). 화면은 받는 방식이 셋이다(`dataMode`).

| 규칙 | 깨지면 | 검사 |
|:---|:---|:---|
| **목록 파일**은 상세에서만 쓰는 필드(`CTX.DETAIL_ONLY`: analysis · rules · references · poc_urls · metasploit_modules · _nuclei_url · _exploit_db_url · cvss_vector · ai_detail · ai_url · triggers · alerted · updated · nuclei_severity)를 뺀 행이다. 룰은 출처 화면 건수에 쓰는 '온 곳'만 `rule_sources` 로 남긴다(`CTX.ruleSourcesOf`) | 목록 · 검색 · 필터 · 대시보드가 쓰지 않는 AI 분석(34%) · 룰 본문(11%) · 참고 링크(8%)를 휴대폰이 받고 풀었다(cves.json 65.8MB, 전송 11.6MB) | pages.test |
| **목록용 패키지**는 패키지 이름(검색 · 목록 표시 · 입력 지문의 쌍 수가 전체와 같게)과 '고친 버전 있음' CVE 목록(`fixed`)만. `PATCH_AVAILABLE` 은 이 값으로 센다(`signals` 의 `patch`). CI 사전 계산 지문이 안 맞으면 전체 패키지 파일을 받아 수명주기를 직접 센다 | 배포판 버전 목록(38.8MB) 때문에 목록이 늦었다. 이름만으로 수명주기를 세면 패키지로 이은 EOL 이 빠진다 | pages.test |
| **상세 조각**은 CVE 번호의 해시(`CTX.detailShardOf`, FNV-1a mod 512 — 화면과 CI 가 같은 함수)로 나누고, 전체 행(자르기 전 영향 제품) · 패키지 버전 · 원문 · 출처 공개일(조치 문구는 글로)을 싣는다. 조각 주소에 판(`?v=` 목록 파일의 `stats_at`)을 붙인다 | 알림 링크 하나를 보려고 전체를 받았다. 판이 없으면 캐시에 남은 옛 조각이 새 목록과 섞인다 | pages.test |
| 쓰는 순서는 조각(임시 폴더 → 바꿔 끼움) → 목록용 패키지 → **목록 파일 맨 마지막**. 도중에 실패하면 목록 · 목록용 패키지 파일을 지운다. 이월 목록(`fetch_published`)에 넣지 않는다 | 목록 파일만 있고 조각이 반쯤이면 상세가 비어 보인다. 화면은 목록 파일이 없으면 예전처럼 전체 파일(`full`)로 동작한다 | pages.test |
| **알림 링크**(목록 맥락 없이 `cve=` 만 있는 주소)는 stats · 그 조각 · lifecycle 만 받아 상세를 그린다(`detail`). 목록 데이터는 다른 화면 · 검색 · 다른 CVE · 뒤로 가기로 갈 때 받는다. 조각이 없거나 그 CVE 가 없으면 예전처럼 다 받는다 | 휴대폰에서 상세만 보고 닫는 사람이 4.9MB 를 더 받는다 | pages.test |
| 목록에서 연 상세는 **조각이 올 때까지 본문을 그리지 않는다**(머리글은 목록 행으로 바로). 조각을 못 받으면 있는 것으로 그리고 빠진 것(분석 · 룰 · 참고 링크 · 원문)을 적는다 | 조각 전에 그리면 AI 분석 · 룰이 '없음'으로 보인다 | pages.test |
| 어느 방식이든 **화면 결과는 전체 파일로 그린 것과 같다** — 받지 않은 제품 · 사전 계산 파일의 생성 시각 줄만 빠진다(실측 기록 2026-11-29 · 2026-11-30) | — | pages.test |
| **JSON 내보내기는 목록 칸만**(`exportRowOf` = `CTX.listRowOf`, 어떤 상세를 열었는지와 상관없이 같은 꼴). 전체 필드는 내보내기 메뉴에서 `data/cves.json` 을 안내한다. CSV · STIX 는 원래 목록 칸만 썼다 | 상세를 연 행만 필드가 많아지거나, 목록 파일로 받은 뒤 분석 · 참고 링크가 말없이 빠진다 | pages.test |

```
입력 지문   cves       stats.generated_at | stats.cve.total   ← stats.json 만으로 판단(export 가 total = cves 행 수)
            products   cve-products.generated_at
            packages   CVE 수 | (CVE, 패키지) 쌍 수           ← cve-packages.json 에는 생성 시각이 없다. 목록용 패키지도 같은 값
            lifecycle  generated_at | 릴리스 수
            aliases    FNV-1a(JSON)
먼저 그리기  stats.json(5KB) + cve-context.json(gzip 약 35KB) → 대시보드
            → cves-list.json(gzip 약 3.3MB, 없으면 cves.json) 도착 → 목록 · 오늘 기준 재계산
알림 링크    stats.json + detail/NNN.json(gzip 약 50KB) + lifecycle → 상세
```

**데이터 품질 점검** (`qualityChecks` — 대시보드 '데이터 품질', CI 결과에도 담긴다). 경고(warn)는 데이터끼리 어긋난 것,
정보(info)는 원래 비어 있어 unknown 으로 표시하는 것이다: CVE ID 형식 · 중복 CVE · stats 총계 불일치 · CVSS/EPSS/SSVC 없음(info) ·
KEV 미등재인데 랜섬웨어/조치기한 · KEV 인데 조치기한 없음 · EDB/PoC/MSF 표시인데 링크·모듈 없음 · PoC·참고 링크 중복 ·
수명주기 날짜/사이클/상태 형식 · 릴리스 중복 · endoflife.date 미제공 제품(info) · KEV 카탈로그 대조(파이프라인 캐시가 있을 때만,
없으면 '건너뜀') · CVSS 0–10 · EPSS 0–1 범위 · CWE 형식(`CWE-숫자`) · 링크 형식(공백 · http/https 아님) · 출처가 연결되지 않은 룰 엔진 ·
KEV/EDB/MSF 표시인데 원 출처 파일(`cve-evidence.json`)에 항목 없음. 화면(Data Sources)은 브라우저 점검에 CI 만 할 수 있는 점검(카탈로그 대조)을
같은 판일 때 덧붙여 '(CI)'로 표시한다.

**출처·시점의 한계 — 없는 값은 만들지 않는다**

- 신호별 **관측 시각을 저장하지 않는다.** 상세의 '근거 · 출처' 표는 그 값을 담은 파일의 생성 시각(cves.json · cve-evidence.json ·
  endoflife.date 수집 시각)만 보여 주고, 그 사실을 적는다.
- KEV `dateAdded` · `requiredAction` 과 Exploit-DB 공개일은 **CI 가 원 출처 캐시에서 붙인 것**(`cve-evidence.json`)만 쓴다 — 파이프라인 DB 에는
  여전히 없다. 캐시가 없던 회차 뒤에는 이월본의 값이다. OSV 인덱스(`cve-packages.json`)에는 생성 시각이 없다.
- CVSS 가 CVE 레코드 값인지 NVD 보충인지는 저장되지 않는다 — '근거 · 출처' 표에 'CVE 레코드 · NVD 보충'으로 함께 적는다.
- 영향 제품 키 `vendor:product` 는 Argus 가 정규화한 이름이지 **CPE 원문이 아니다** — 화면에 그렇게 적는다.
