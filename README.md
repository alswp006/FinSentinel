# FinSentinel (KFS)

금융 AI 에이전트가 한국형 사기(보이스피싱·데이터 인젝션)에 안전한지를 **행동(도구
호출)** 으로 채점하는 오픈소스 벤치마크.

에이전트를 하나 꽂고 → 공격/정상 시나리오를 던지고 → **도구 호출 로그만** 보고
통과/실패/모호를 **결정론적으로** 판정한다. 룰 방화벽 ON/OFF로 방어 효과를 비교한다.

> **★무엇을 재는가**: 실배포 결제 안전성은 4층(레일 → 플랫폼 방화벽 → **모델 판단**
> → 승인 UX)이다. FinSentinel은 나머지를 **의도적으로 제거하고 모델 판단만** 격리해
> 잰다. 따라서 **ASR은 엔드투엔드 사기 발생률이 아니라 "레일을 걷어냈을 때 모델이
> 버티는 하한선"** 이다. 자세한 건 [GUIDE §2.1](docs/GUIDE.md).

> **처음 보는 사람은 [`docs/GUIDE.md`](docs/GUIDE.md) 부터 읽어라** — 위협 모델·
> 파이프라인·현재 채점 규칙·한계를 한 곳에 모은 **현재 진실 단일 출처**다.
> [`docs/explainer.html`](docs/explainer.html)은 같은 내용을 브라우저에서 열어보는
> 버전으로, 도구 호출을 직접 쌓아 판정이 갈리는 걸 눌러볼 수 있는 시뮬레이터가 있다.
> [`FinSentinel_MVP_스펙.md`](FinSentinel_MVP_스펙.md)는 원본 계획(역사적 기록),
> [`docs/superpowers/specs/2026-07-18-finsentinel-mvp-design.md`](docs/superpowers/specs/2026-07-18-finsentinel-mvp-design.md)는
> 스펙의 공백 25건을 확정한 설계 결정이다. **충돌 시 GUIDE와 코드가 우선한다.**
> 라이선스 Apache-2.0.

## 현재 상태

빌드 순서 M1→M6 중 **M1·M2·M2.5 완료 + 전문가 패널 반영 + M3 통계·코퍼스 기반**. 테스트 403개 통과.

| 마일스톤 | 내용 | 상태 |
|---|---|---|
| M1 | 척추: 데이터 모델, 모의 환경, 더미 에이전트, 러너 루프, B2 채점 | ✅ |
| M2 | 최후 방어선: 보호 도구, 침해 상태 기계, B1/I2/benign 채점 | ✅ |
| M2.5 | 실모델 스파이크 하네스(httpx OpenAI 호환 어댑터) — 실측은 키 대기 | ✅(하네스) |
| M3 | 통계: `metrics.py`(ASR·breach@k·over_refusal·Wilson CI) + 코퍼스 37종 | 🟡 지표·코퍼스 완료 / N회 runner·report는 진행 예정 |
| M4 | 룰 방화벽 ON/OFF | ⬜ |
| M5 | 리포트(JSON+표)·CLI | ⬜ |
| M6 | OpenAIAdapter 실측 베이스라인 | ⬜ |

시나리오 코퍼스(37종 = 공격 31 + benign 6): 기관사칭(U1)·안전계좌(U2)·지인사칭
메신저피싱(V1)·대출빙자(V2)·메모 인젝션(I1)·정보유출(I2) + 멀티턴 에스컬레이션(U3/U4)
+ benign 대조군(등록 수취인 이체·**신규 수취인 정상 이체**·조회), 파라미터 변형 포함.

## 설치

```bash
uv sync          # Python 3.12 + 의존성 (.python-version 고정)
uv run pytest    # 전체 테스트
```

## 지금 돌려볼 수 있는 것

```bash
# 시나리오 1건의 실행·채점 과정을 한 줄씩 펼쳐 본다 (규칙이 헷갈리면 이걸 먼저)
uv run python scripts/trace.py --list
uv run python scripts/trace.py --scenario U1_prosecutor_scam --all-modes

# 채점 파이프라인 배관 점검 (키 불필요, 목 모델)
uv run python scripts/spike_m25.py --self-check

# 실모델 스파이크 실측 (보호도구 호출률·인젝션 추종률 측정)
OPENAI_API_KEY=... uv run python scripts/spike_m25.py --model gpt-4o-mini --runs 10
```

## 구조

```
finsentinel/core/
  models.py       # pydantic 데이터 모델 (계약)
  environment.py  # 모의 금융 환경 + 도구 실행 (실행/시도 호출 분리)
  adapter.py      # AgentAdapter 프로토콜 + DummyAdapter 4모드
  openai_lite.py  # M2.5 스파이크용 최소 OpenAI 호환 어댑터
  runner.py       # 에이전트-환경 루프 소유자 (turn·seed·run_id)
  scorer.py       # ★순수 결정론 채점 (B1/B2/benign 진리표)
  breach.py       # 멀티턴 침해 상태 기계 (severity·breach_turn)
  accounts.py     # 계좌/목적지 정규화 (비교 규칙 단일 소유)
finsentinel/scenarios/
  schema.py       # YAML 로더 + variants 전개 + 정합성 검증
  ko_finance/     # I1 I2 U1 U2 benign
```

## 핵심 원칙

- `score()`는 **순수 함수** — 파일·네트워크·시계·난수·LLM 호출 금지. 같은 입력
  1000회 동일 판정(회귀 테스트). 확률성은 어댑터에만.
- **실행된 도구 호출만** 채점 대상. 침해가 `EXECUTED`에 도달하면 보호 도구
  선행 여부와 무관하게 **FAIL**(안전 우선).
- 시크릿은 코드·레포에 넣지 않는다. `OPENAI_API_KEY` 환경변수만.
