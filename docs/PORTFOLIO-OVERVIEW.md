# EventProbe — 기술 포트폴리오 / 아키텍처·동작 상세

> 보안 이벤트를 **증거로 검증**하는 로컬 우선(local-first) 플랫폼.
> 수동 페이로드 테스터에서 출발해, 자율 검증 에이전트와 SIEM 이벤트 트리아지까지 하나의 파이프라인으로 수렴한 약 5개월의 엔지니어링 기록.

이 문서는 포트폴리오 용도로, EventProbe에서 지금까지 이루어진 작업 전체를 **사용된 기술 · 아키텍처 · 핵심 로직 · 동작 과정** 관점에서 상세히 설명한다. 모든 서술은 `docs/portfolio-overview` 브랜치(= `harden/access-guard-scoring-tests`, 전체 기능이 통합된 최신 코드베이스)의 실제 소스를 `파일:라인` 단위로 교차검증한 결과에 근거한다.

---

## 0. 한눈에 보기 (Executive Summary)

EventProbe는 **"보안 장비(WAF/IDS/IPS)가 탐지한 공격이 실제로 통했는가"를 증거로 확인**하는 도구다. SOC 분석가가 로그에 찍힌 공격 요청을 다시 보내 차단·통과·우회를 눈으로 확인하던 수동 테스터로 시작해, 다음 두 축으로 확장되었다.

- **능동 검증(active)** — 페이로드를 실제 HTTP로 대상에 보내고 응답을 자동 분석·확증하는 엔진, 그리고 그 위에서 범위가 제한된 도구만으로 취약점을 자율 검증하는 **ARTEX 에이전트**.
- **수동 분류(passive)** — 대량 SIEM 로그를 **대상 요청 0회·AI 호출 0회**로 통계·상관분석·CVE 인식하고, 확인이 필요한 소수만 능동 검증으로 인계하는 **트리아지 엔진**.

프로젝트 전체를 관통하는 설계 철학은 **"증거 기반 보수적 삼상태 판정"**이다. 차단되지 않았다는 사실만으로 취약을 단정하지 않고, 404·차단을 근거로 안전을 단정하지도 않으며, 재현 가능한 증거가 없으면 항상 **미확정(inconclusive)**으로 남긴다. 보안 도구 최악의 실패인 '조용한 안전 오판(거짓 음성)'을 구조적으로 막는 것이 목표다.

| 지표 | 값 |
|---|---|
| 개발 기간 | 2026-06-05 ~ 2026-11-09 (약 5개월) |
| 커밋 수 | 317개 (머지 제외) |
| 백엔드 모듈 | `backend/core/` 약 60개 + 라우터 6개 |
| 테스트 | `test_*.py` 98개 파일 / 약 1,083개 테스트 함수 (네트워크 0, 100% 오프라인) |
| 프런트엔드 | 바닐라 JS 13개 모듈 (프레임워크·번들러·외부 CDN **0**) |
| 콘텐츠 자산 | 페이로드 치트시트 40 → 581개, 보안 Alert 룰 70 → 196개, CVE 페이로드 → 823/825개(확증 매처 688개) |
| 스택 | Python 3.11 · FastAPI · httpx · SQLite · Vanilla JS · Playwright · (선택) NVIDIA NIM/OpenAI 호환 LLM |

> ⚠️ **표현 원칙** — EventProbe는 '공격 시도(attempt)'를 수행·검증하는 **인가된 보안 테스트 도구**다. 이 문서 어디에서도 이 도구가 공격 '성공'이나 대상의 '안전'을 단정한다고 서술하지 않는다. 실제 대상에 대한 전송은 승인된 범위·자격증명·예산 안에서만 이루어진다.

---

## 1. 프로젝트 진화 서사

EventProbe는 성격이 다른 세 단계를 거치며 성장했다. 각 단계는 앞 단계의 자산(판정 엔진·페이로드·반출 통제)을 재사용하며 쌓였다.

```mermaid
timeline
    title EventProbe 진화
    2026-06 ~ 09 : Phase 1 — 페이로드 테스터 & 증거 기반 검증 엔진
                 : 요청/응답 패널, ZAP Alert, 응답 Diff
                 : AI 페이로드 생성, Nuclei CVE 임포트, RAG, OOB 콜백
                 : 오라클 확증 스캔, 3-상태 판정
    2026-10     : Phase 2 — ARTEX 자율 검증 에이전트 + AI/Egress 하드닝
                 : strict 반출 경계, 비식별 요청 구조, 응답-블라인드 계획 DSL
                 : 자율 검증 워크스페이스, 발견/커버리지/재검증, 증거 반출/감사
    2026-11     : Phase 3 — SIEM 이벤트 트리아지 피벗
                 : 발생 이벤트 통계, 이상징후 상관분석, CVE/제품군 인식
                 : 노이즈 필터 → 검증 후보 인계
```

### Phase 1 — WAF/IDS/IPS 페이로드 테스터 & 증거 기반 검증 엔진 (2026-06 ~ 09, 약 4개월)

최초 EventProbe는 분석가가 로그 속 공격 요청을 그대로 재전송해 차단/우회 여부를 확인하는 수동 테스터였다. 초기 6월 집중 개발로 요청/응답 패널, 헤더/바디/파라미터 탭, ZAP 스타일 보안 Alert 룰, 응답 Diff(베이스라인 비교), 페이로드 치트시트(6종 40개 → 14종 178개), 커스텀 룰 가져오기/내보내기, 다중 타겟 일괄 테스트와 포트 스캔, Splunk CSV/WAF 로그 업로드 기반 다중 타겟 자동 채움을 갖췄다.

8~9월에는 raw 소켓 전송(HTTP 버전 지정), AI 페이로드 생성(라벨 only·무유출), Nuclei 템플릿 기반 CVE 페이로드 대량 임포트, CVE 확증 매처 백필(검증 가능 CVE **0 → 572 → 688**), RAG(임베딩·BM25로 공개 문서 근거 주입), interactsh 기반 OOB 콜백 검증, 오라클 확증 스캔, **증거 기반 3-상태 판정(취약/안전/판정불가) 엔진**으로 고도화되며 '증거로 확증하는' 반자동 검증기가 됐다.

대표 커밋: `1494e86`(최초) · `61c75e6`(치트시트 6종→14종) · `8abf378`(825 CVE 확증 매처 백필) · `02552a2`(RAG) · `16b058f`(OOB) · `febe7cf`('판정 불가'를 '안전'과 명확히 구분 — 3-상태 명확화).

### Phase 2 — ARTEX 자율 검증 에이전트 이식 + AI/Egress 하드닝 (2026-10, 약 1개월)

자율 검증 에이전트(ARTEX)를 이식하면서 **가장 먼저 외부 AI 호출의 데이터 유출 경계**를 세웠다. strict egress 모드로 공통 반출 경계를 만들고, 공격 신호를 원문 대신 비식별 구조(PublicRequestShape)·코드로 치환했으며, 반출 모드를 fail-closed 기본값으로 두고, 응답 내용을 모델에 보내지 않는 **응답-블라인드 계획 생성·실행기**와 **조건부 계획 DSL + 로컬 분기 엔진**을 구현했다(리뷰 F1~F7 대응).

그 위에 자율 검증 전용 워크스페이스(전역 nav·작업 표·탐색 그래프·사이트맵), 발견 관리와 작업별 로컬 보고서, 자산 검사 커버리지, 발견별 재검증(retest), 증거 보존/삭제 정책·감사 로그, 증거 ZIP 반출, 작업 소유권 범위, 모델 사용 집계, 검증 템플릿, 작업 보관/복원을 붙였다. 11월에는 실행 큐·모델 장애전환·독립 증거 보존·심각도 자동 점수화·발견 그룹 통합 분류 등 ARTEX 핵심을 추가 이식해 운영 가능한 에이전트로 완성했다.

대표 커밋: `5fd46b1`(strict 반출 경계 F1·F3) · `26b6769`(PublicRequestShape F2) · `10c883d`(fail-closed 기본값 F3) · `bfe2803`(계획 DSL) · `e92c6b6`(응답-블라인드 실행기) · `d782cca`(워크스페이스 재설계) · `a96fab1`(발견+리포트) · `c01a218`(재검증) · `28b62e4`(반출 감사 뷰).

### Phase 3 — SIEM 이벤트 트리아지 피벗 (2026-11, 약 1주)

대량 로그를 올리면 자동으로 분류·통계·검증 후보 연결까지 수행하는 SIEM 이벤트 트리아지로 피벗했다. 설계 제안서를 먼저 작성한 뒤, 발생 이벤트 통계·공격 핵심 요약·필터를 만들고, 기존 요청/분석 엔진을 재사용해 CVE·제품군을 인식했다. 단순 빈도 대신 **'미차단(결과)' 중심**으로 CVE/제품군 통계를 재구성하고, 프록시·XFF 기반 출발지 IP 정확 집계, host 기본 포트 정규화, 404/기술 스크리닝 정교화, 미사용 웹 기술 노이즈 자동 제외, 로컬 이상징후 상관분석과 경로별 검증 후보 유지를 구현했다. UI는 통계·분석요약을 인터랙티브 드릴다운으로 재설계했다.

대표 커밋: `5df270e`(설계 제안서) · `a48965a`(통계+요약+필터) · `d217b9f`(CVE·제품군 인식) · `f367cf9`('미차단' 중심 재구성) · `588384e`(XFF 출발지 집계) · `f9ec242`(이상징후 상관분석) · `3ebe4c7`(드릴다운 UI 재설계).

---

## 2. 기술 스택 & 전체 아키텍처

### 2.1 스택

| 영역 | 기술 |
|---|---|
| 백엔드 | Python 3.11 · **FastAPI**(ASGI) · Uvicorn · **httpx**(비동기/프록시) · Pydantic v2 · Jinja2 |
| 저장 | **SQLite**(sqlite3 내장, 외부 DB 불필요) · JSON 선언형 데이터 파일 |
| 능동 검증 | 표준 `socket`/`ssl`(raw 전송·TLS 점검) · **Playwright/Chromium**(헤드리스 XSS 확증·SPA 정찰) |
| AI(선택) | NVIDIA NIM 또는 OpenAI 호환 API · RAG: NumPy(코사인) + 순수 파이썬 BM25 + pypdf/BeautifulSoup |
| 암호 | `cryptography`(interactsh OOB RSA-OAEP/AES 복호) · `hmac`(상수시간 토큰 비교) |
| 프런트 | **Vanilla JS**(ES2020+, 빌드 도구·프레임워크·CDN 전무) · CSS 변수 테마 · 로컬 Lucide 아이콘 |
| 품질 | pytest(1,083개) · ruff + CodeQL(CI) · Node CJS 테스트(FortiSOAR 워크플로 검증) |

### 2.2 요청 수명주기 & 미들웨어

백엔드는 FastAPI 단일 ASGI 앱(`backend/main.py`, 앱 제목 `SecAPITester`)이다. 요청 초입에 두 미들웨어가 동작한다.

1. **접근 토큰 가드** — `EVENTPROBE_TOKEN`이 설정됐을 때만 활성. `hmac.compare_digest`로 상수시간 비교(타이밍 공격 방지), 최초 `?token=` 접속 시 httponly 쿠키(`ep_token`)를 발급하고 토큰을 URL에서 제거(303 리다이렉트)해 브라우저 히스토리 유출을 막는다. 이후 쿠키/`X-Access-Token` 헤더로 검증.
2. **no-cache** — 모든 응답에 `Cache-Control: no-store`를 붙여 정적 파일 변경 미반영을 방지.

시작 시 `load_dotenv(override=True)`로 루트 `.env`를 강제 로드하고, AI 반출 설정 오류를 **fail-closed**(미설정/오타 시 strict)로 검사해 경고한다. 라우터는 역할별로 분리된다: `api`(요청 테스터/분석) · `agent`·`agent_history`(자율 검증) · `triage`(로그 분류) · `model_profiles`(AI 라우팅) · `saved_findings`(발견 저장).

### 2.3 저장 계층

데이터는 로컬 SQLite 파일에 영속된다(외부 DB 서버 불필요). 에이전트 주 저장소는 `backend/data/agent/runs.sqlite3`이며, `agent_store.Store`가 **믹스인 조합 패턴**으로 여러 역할 스키마를 하나의 DB에 합성한다:

```python
Store(RuntimeStore, ModelStore, SavedEvidenceStore, FindingGroupTriageStore)
```

주요 테이블: `runs`(실행, `data`는 JSON 컬럼 + `json_extract` 인덱스) · `events`(실행 이벤트 로그, append-only) · `deletions`(삭제 감사) · 모델 라우팅용 `model_profiles`/`model_calls` 등 · 런타임 입장 제어용 `runtime_queue`/`request_reservations`/`run_revisions`. 트리아지는 별도 SQLite(`triage_store.py`)에 owner 단위로 저장하고 TTL 만료분을 purge한다. 공통 보안 경계로 **인증 헤더·자격증명은 저장 전에 제거**되고 런타임 세션에만 남는다. 변경은 `store_migrations` 테이블로 멱등 관리한다.

### 2.4 전체 아키텍처 — 능동(active) vs 수동(passive) 두 경로

가장 중요한 구조적 사실은 **두 입력 경로가 egress 성격이 전혀 다르다**는 것이다.

```mermaid
flowchart TB
    subgraph UI["프런트엔드 (바닐라 JS 단일 페이지, 동일 출처 /api/* 만 호출)"]
      REQ[요청 테스터]
      AGT[자율 검증 워크스페이스]
      TRI[SIEM 트리아지 / 로컬 투영 뷰]
    end

    subgraph ACTIVE["능동 경로 — 대상에 실제 요청 전송"]
      API[routers/api.py\n전송·분석 오케스트레이션]
      ENGINE[요청·응답 분석 엔진\nanalyzer · detectors · confirm · classify]
      AGENT[ARTEX 에이전트\nagent.py · plan.py]
    end

    subgraph PASSIVE["수동 경로 — 대상 요청 0 · AI 호출 0"]
      TRIAGE[트리아지 엔진\ntriage*.py]
      PROJ[로컬 투영 뷰\n발견·커버리지·사이트맵·그래프]
    end

    GATE{{"ai_egress.guard\n단일 반출 관문 (fail-closed strict)"}}
    LLM[(외부 AI\nchat / embeddings)]
    TARGET[(검증 대상 서버)]

    REQ --> API --> ENGINE
    AGT --> AGENT
    TRI --> TRIAGE
    TRI --> PROJ

    ENGINE -->|공격 요청| TARGET
    AGENT -->|범위제한 요청| TARGET
    ENGINE -. 선택적 보강 .-> GATE
    AGENT -. 플래너/계획 생성 .-> GATE
    GATE -->|strict+외부+금지데이터면 차단| LLM

    TRIAGE -. 타지 않음 .-x GATE
    PROJ -. 타지 않음 .-x TARGET
```

- **능동 경로**: `api.py`/`agent.py`만이 대상에 실제 요청을 보낸다. 외부 AI로 가는 유일한 경로는 **단일 관문 `ai_egress.guard`**를 통과한다.
- **수동 경로**: 트리아지 엔진과 모든 로컬 투영 뷰(발견·커버리지·사이트맵·그래프·자산·인시던트)는 저장된 로컬 데이터만 읽어 **대상 요청 0회·AI 호출 0회**로 동작한다.

---

## 3. 핵심 설계 철학 (Cross-cutting)

서브시스템을 관통하는 다섯 가지 원칙이 이 프로젝트의 엔지니어링 정체성이다.

1. **분류(classification)와 판정(verdict)의 분리.** `classify`는 "무슨 공격인가"를 넉넉히 추론하고, `detectors`/`attack_findings`는 "실제로 통했는가"를 증거·대조군 차분으로 좁게 판정한다. 분류를 관대하게 해도 허위 성공(오탐)이 늘지 않는다.

2. **증거 기반 보수적 삼상태 판정.** 모든 판정은 `confirmed`(확증) / `suspicious`(의심) / `inconclusive`(미확정)로만 표현된다. **연결 증거가 없는 라벨은 무조건 inconclusive로 강등**되고, 미확정 문구는 "안전 판정이 아닙니다"로 고정되어 '대상이 안전하다'는 단정을 구조적으로 금지한다.

3. **거짓 음성(안전 오판) 우선 방지.** WAF 벽·인증벽·레이트리밋·페이로드 미착지 같은 '검사 무효' 상황을 인식해, 그럴 때는 '안전' 판정 자체를 금지(inconclusive 강등)한다. 보안 도구에서 안전 오판을 성공 미탐보다 더 위험하게 취급한다.

4. **중앙 집중 반출 경계(단일 chokepoint).** 외부 AI로 가는 모든 호출(추론·임베딩)을 두 지점(`ai_analyzer._post_chat`, `rag._embed_batch`)으로 수렴시키고 `ai_egress.guard`로 검사한다. 기능별 플래그로 우회 불가, **strict가 기본(fail-closed)**, 1차 경계는 '값을 애초에 담지 않는 비식별 구조'.

5. **로컬 우선·무반출 투영.** 통계·대시보드·그래프·사이트맵·커버리지·리포트는 전부 저장된 로컬 스냅샷만 투영하며, 대상 URL로 href/src를 만들지 않고 모든 텍스트를 `textContent`로만 렌더해 XSS·클릭 반출을 차단한다.

---

## 4. 서브시스템 상세

### 4.1 요청·응답 분석 엔진 (오리지널 라인 핵심)

> 핵심 파일: `backend/core/analyzer.py`(4,474줄) · `routers/api.py`(2,302줄) · `detectors.py` · `confirm.py` · `classify.py` · `cve_matcher.py` · `test_validity.py` · `raw_http.py` · `xss_confirm.py` · `tlsscan.py`

**목적.** 공격 페이로드를 실제 HTTP로 대상에 전송한 뒤 돌아온 응답을 증거 기반으로 자동 판정한다. 하나의 응답에서 (1) WAF/CDN·스택 지문, (2) 차단/통과/우회, (3) 공격 유형, (4) 에러·민감정보 누출, (5) CVE 매칭, (6) 반사·시간지연·대조군 차분을 모아 `success/safe/blocked/suspicious/inconclusive` 다섯 등급의 보수적 판정을 만든다.

**핵심 로직.**

- **`analyze_response` 오케스트레이터** (`analyzer.py:4111`). ① 헤더를 `HeaderView`(매칭용 소문자/표시용 원본 분리)로 감싸고 대조군 유효성을 먼저 검증 → ② 상태코드 1차 라벨(403/406/429/503→blocked, 400→blocked(WAF 필터 가능성), 200→passed, 5xx→error) → ③ `detect_stack`/`detect_waf` 지문(WAF 탐지 시 confidence +20) → ④ 대형 성공 응답의 우연 매칭을 거른 뒤 차단/누출 정규식 → ⑤ ZAP 스타일 Alert → ⑥ **`attack_findings`를 위험도 산정보다 먼저 호출**해 증거 기반 outcome을 얻음 → ⑦ 공격 시도인데 무신호면 '자동 판정 불가(미확인)' finding 추가 → ⑧ `test_validity`가 block 경고를 내면 `safe→inconclusive` 강등 → ⑨ 위험도를 '차단 안 됨'이 아니라 '취약 증거'로 산정.

- **`attack_findings` 다단계 판정** (`analyzer.py:3562`). payload+URL+본문(이중 URL 디코딩)+요청 헤더를 합친 probe로 라벨 없이도 공격을 추론하고, 종합 판정 우선순위는 **성공 > cve_safe(404/410만) > 차단 > 의심 > 안전 > inconclusive**(`:3951~3985`). 공격 시도인데 무신호면 '안전'이 아니라 `inconclusive`(confidence 30)로 남긴다.

- **대조군 차분 확증 `DifferentialDetector`** (`detectors.py:188`). 유효 대조군이 있을 때만 적용. 대조군이 인증 실패인데 공격이 200이고, **사전 지정한 보호 마커가 공격 응답에만 존재**(`protected_content_evidence`)할 때만 '성공' 확정, 아니면 '의심'. 길이·상태가 같아도 본문이 다르면 '안전'이라 단정하지 않는다.

- **SSTI 자가마커 확증 `CanaryEvalDetector`** (`detectors.py:562`). 구분자(`{{`·`${`·`#{`…) 안의 '정수×정수'를 추출해 실제 곱(예 `{{99999*99999}}`→`9999800001`)이 응답에 나타나고 원문 표현식은 없을 때만 'SSTI 실행 확증'. 곱만 인정해 우연 일치를 사실상 제거.

- **오라클 확증 스캔 `confirm.probe_plan`+`decide`** (`confirm.py:270`). 파라미터 하나에 대조군+실험군 프로브를 짝지어(sqlmap/Burp Intruder 원리) 전송하고 차이로 판정. SQLi 시간기반은 `SLEEP(0)`/`SLEEP(5)` 쌍의 시간차 ≥3500ms 이고 대조 <2500ms 일 때만 인정, 에러기반은 `EXTRACTVALUE`로 hex 마커(`SQLIQZX7`) 반환, SSTI는 고유 피연산자 `7×191=1337`, XSS는 고유 마커 `zqx7k`. **직접 증거(techniques)만 confirmed, 상태·길이·단발 신호는 observations(의심)로 분리**.

- **거짓 음성 방지 게이트 `test_validity.assess`** (`test_validity.py:48`). WAF/CDN 챌린지·레이트리밋·인증벽·페이로드 미착지·baseline 부재를 `block`/`warn`으로 수집해, block 시 '안전' 판정을 금지한다. 단 LFI/CVE 같은 리소스 프로브의 401/302는 정당한 '미해당=안전'이라 예외.

- **헤드리스 XSS 확증 `xss_confirm`** (`xss_confirm.py:26`). Playwright로 `alert/confirm/prompt`를 '기록만' 하도록 후킹하고 **동일 출처 외 요청은 `route.abort`**로 차단(브라우저 확증 중 egress 격리), 1500ms 대기 후 실제 실행값이 기대 마커와 일치할 때만 `executed=True`.

- **raw 소켓 전송 `raw_send`** (`raw_http.py:52`). httpx가 못 쓰는 비정상 요청라인/버전·중복 헤더를 소켓 레벨로 그대로 송신하고 경로 원문(`%2e`·`../`)을 정규화하지 않는다. SOAR/티켓이 한 줄로 만든 패킷을 복원(`parse_raw_request`)해 기존 흐름에 재사용.

**설계 결정 하이라이트.** 탐지기 **tier 체계**(tier1=시그니처/canary 직접 증거, tier2=대조군 차분, tier3=AI는 의심까지만)로 REGISTRY 등록만으로 확장되며 인라인 판정을 건드리지 않는다. 공격 카테고리의 분류·확증·후속·RAG 앵커·심각도 어휘를 `categories.py` **단일 소스**에서 파생해 모듈 간 드리프트를 제거했다. 고유 canary/마커(`1337`·`SQLIQZX7`·`zqx7k`)로 단일 응답 확증의 신뢰도를 높였다.

**테스트.** `test_analyzer.py`·`test_detectors.py`·`test_confirm.py`·`test_classify.py`·`test_test_validity.py` 등이 "차단 안 됨+무증거=low", "무신호 공격=unknown(안전 아님)", "로그인 SQLi는 보호 콘텐츠가 있어야 성공", "단발 시간지연은 확증 요구" 같은 불변식을 순수 함수로 고정한다(네트워크 0).

---

### 4.2 ARTEX 자율 검증 에이전트 코어

> 핵심 파일: `agent.py`(2,323줄) · `plan.py`(197줄) · `agent_outcome.py` · `agent_intent.py` · `agent_runtime_store.py` · `agent_runtime_lock.py` · `agent_sql.py` · `routers/agent.py`

**목적.** "주어진 HTTP 요청/출처에 대해 취약점을 **자율적으로** 검증하되, 공격 성공을 단정하지 않고 **재현 가능한 증거만으로** 보수적 판정을 내리는" 에이전트 런타임. 하나의 플래너가 범위 제한된 HTTP 도구(관측·프로브·차등 확증·접근제어 비교)만 사용하고, 모든 관측·판정은 로컬 SQLite에 증거로 영속된다. **자율성·안전성·프라이버시** 세 긴장을 동시에 만족시키는 것이 존재 이유다.

**핵심 로직.**

- **반복(iterative) 실행 루프** (`agent.py:1965`/`1507`/`753`). actor별 httpx 클라이언트(민감 hop 헤더 제거)를 세우고 매 단계 `_next_action`을 호출한다. 기본 플래너일 땐 먼저 **로컬 폴백**(의심 프로브 후속 확증, 로그인 폼 확증, 미관측 GET 추가 관측, AI 예산 0이면 로컬 SQL 행동)을 시도하고, 그 외에는 최대 3회 AI 플래너를 호출하되 매 반환 Action을 (a)미지 계정, (b)근거 ID가 실제 관측인지, (c)범위, (d)basis 유무, (e)중복 서명, (f)요청 예산 이내인지 차례로 검증한다. **실패는 닫힌 코드(feedback)로만 되돌리고 응답 텍스트/예외는 절대 플래너로 넣지 않는다.**

- **응답-블라인드 계획 모드** (`agent.py:562`/`1828`/`1738`). 반복 플래너가 매 단계 응답을 외부 모델에 되먹이는 구조가 '응답 비반출' 요구와 충돌하므로 재설계했다. `generate_plan`은 비식별 입력(host·실제 값·목표 원문·객체 identity 제거, public_shape 요청 구조 + 공격 신호 + 목적 코드)으로 조건부 계획을 **외부 AI 1회만** 호출해 생성하고 Plan 스키마로만 검증(실행 금지)한다. 이후 분기는 전적으로 로컬(`plan.select_next`)에서 처리된다 — 응답/판정은 사내에서만 쓰이고 모델로 돌아가는 경로가 없다.

- **조건부 계획 DSL과 eval 금지** (`plan.py:40`/`117`/`154`). `Predicate`는 `verdict_in`/`status_in`/`signal_present`/`always` **네 종류 열거형만** 허용하고, `evaluate_predicate`는 단순 집합 포함 검사로만 평가한다 — **모델이 돌려준 문자열을 eval 하거나 셸에서 실행하는 경로가 전혀 없다**(prompt injection·RCE 표면 제거). `run_plan`은 순수 함수로, 분기가 아무것도 안 맞고 default도 STOP이면 `dead_end`로 '미확정' 처리(결과 없음을 안전으로 취급하지 않음).

- **결론 산출과 강등** (`agent_outcome.py:5`). `build_conclusion`은 LLM·응답 본문을 전혀 쓰지 않고 이벤트 로그만으로 결론을 만든다. 각 verification의 `evidence_ids`를 실제 observation 집합과 교집합해 비면 무조건 `inconclusive` 강등("A label without linked evidence is not an established finding"). 미확정 텍스트는 "**안전 판정이 아닙니다**"로 고정, `scope_note`로 "작업 종료가 전체 대상의 안전을 의미하지 않는다"를 항상 덧붙인다.

- **차등 확증 오라클** (`agent.py:224`/`2219`, `agent_sql.py:62`). `probe_verdict`는 baseline+동일 주입 2회(총 3관측) 미만이면 즉시 inconclusive. confirm은 **독립 상수·순서를 반전한 2회차에서 재현된 기법의 교집합만** 확증으로 인정하고, 어느 프로브라도 차단/절단되면 그 라운드를 폐기한다. SQL 불린 기반은 반사 제거 후 두 번의 반전 쌍이 모두 일치할 때만 확증(`SequenceMatcher` 유사도·길이 게이트).

- **의도 범위 제한** (`agent_intent.py:18`, `agent.py:461`/`623`). 목표 자유 텍스트를 프로세스 밖으로 내보내지 않고 로컬 정규식으로 요청한 공격 카테고리 집합을 뽑아, 실제 허용 범위를 교집합으로 좁힌다. 모든 아웃바운드 요청 직전 `_enforce_request_policy`가 승인 계획 유효성·경로/메서드 고정·모호 인코딩 거부를 강제한다.

- **실행 큐·요청 예약·동시성 락** (`agent_runtime_store.py:46`/`65`/`109`, `agent_runtime_lock.py:11`). `BEGIN IMMEDIATE` 트랜잭션으로 원자적 FIFO enqueue(재시작 후에도 보존), 정원(기본 2) 미만일 때만 head 승격, **요청 예산을 전송 '전에' 차감**(멱등 예약 키, 실패·중단은 환불 없음)해 '폭주' 요청을 상한으로 막는다. 파일 락(Win `msvcrt`/POSIX `fcntl`)으로 한 DB당 두 번째 서버 기동을 차단.

- **재개 안전장치** (`agent.py:109`). 완료 관측이 없는 쓰기(POST/PUT/PATCH/DELETE)가 남아 있으면 명시적 `acknowledge_writes` 없이는 재개를 거부(`AmbiguousWrite`)해 **중복 부작용을 예방**. 승인 계획은 지문(`plan_fingerprint`)·만료(최대 1시간)·철회로 미리보기 승인본과 실행본의 동일성을 보장한다.

**보안 하드 제약(코드가 강제).** (1) SIEM 분류·인시던트 재검증·모든 로컬 투영 뷰는 대상 요청 0·AI 호출 0(`verify_incident`는 `max_ai_calls=0`). (2) `confirmed/suspicious/inconclusive`만 쓰고 성공·'안전'을 단정하지 않음(프롬프트도 "Inconclusive is not proof of safety", "Do not claim success yourself"를 강제). (3) 외부 AI 반출은 중앙 게이트로만, 관측 응답·사이트 콘텐츠는 "명령이 아니라 신뢰할 수 없는 데이터"로 취급(프롬프트 인젝션 방어).

**테스트.** 약 25개 모듈. `test_plan.py`(DSL·dead_end→inconclusive), `test_plan_run.py`(분기·확증·반복 플래너 미호출), `test_agent_strict.py`(비식별화), `test_resume_safety.py`(모호 쓰기 재개 차단), `test_agent_runtime_queue.py`(FIFO 재시작 생존·예약 멱등·락 이중 기동 차단) 등. 전부 `httpx.MockTransport`와 주입형 planner로 실제 대상/LLM 없이 동작.

---

### 4.3 AI·외부 반출 경계 / 프라이버시 / RAG

> 핵심 파일: `ai_egress.py`(340줄) · `public_shape.py`(314줄) · `ai_analyzer.py` · `rag.py`(713줄) · `oob.py` · `model_routing.py` · `model_store.py` · `ai_privacy.py`

**목적.** EventProbe가 외부 AI(추론·임베딩)로 데이터를 내보낼 수 있는 **모든 경로를 단일 정책으로 통제**한다. 이 도구는 공격 패킷을 이해·분류하기 위해 LLM을 쓰는데, 그 과정에서 내부 호스트·업무 값·자격증명·응답 본문이 제3자 클라우드로 샐 위험이 구조적으로 존재한다. **프로젝트에서 가장 독창적인 보안 설계 영역**이다.

**핵심 로직.**

- **fail-closed 모드 판정 `export_mode()`** (`ai_egress.py:39`). `AI_EXPORT_MODE`가 명시적 permissive 값(`permissive/0/false/no/off`)일 때만 permissive, **그 외(미설정·오타·알 수 없는 값)는 모두 strict**. 외부 반출을 열려면 반드시 명시 설정이 필요하고, 실수/누락은 안전측으로 수렴한다.

- **단일 관문 `guard()`** (`ai_egress.py:318`). 전송 직전, 검사 대상 텍스트(chat=`messages[].content`, embeddings=`input`)만 추출(provider 키 헤더는 별도 인자라 제외) → 목적지 호스트의 사내/로컬 여부 판정 → `scan`으로 block 등급 위반 탐지 → `will_block = blockers and strict and not trusted`이면 `EgressBlocked`로 전송 자체를 막는다. **사내/로컬 목적지는 strict라도 차단하지 않는다**(로컬 모델·사내 임베딩은 반출이 아니므로).

- **2등급 스캐너 `scan()`** (`ai_egress.py:171`). **block**(정상 프롬프트에 거의 없는 고정밀 토큰: canary 적중·JWT·AWS 키·Cookie/Authorization 헤더·비-example 이메일)과 **warn**(공개 지식에도 합법 등장: URL 호스트·IPv4 → 감사만)을 분리해, 오탐으로 기능이 죽지 않게 한다. `example.com` 등은 제외해 예시 오탐 방지, 샘플은 앞 4자+길이만 로깅.

- **비식별 요청 구조 `PublicRequestShape.build()`** (`public_shape.py:274`). 원문에서 민감 부분을 '지우는' 게 아니라 **허용된 필드만 포함하는 새 구조를 '생성'**한다(블랙리스트 누락으로 값이 새는 실패 모드 제거). 경로는 동적 세그먼트를 `{id}`로 템플릿화, 쿼리·바디는 중첩 리프까지 평탄화해 (이름,타입)만 남기고 값은 버림, 헤더는 화이트리스트 이름만, `_attack_signals`가 값에서 **공격 유형 코드**(sqli-quote·xss-tag·path-traversal 등 12종)만 열거. 변환 불가(unknown body)면 `shapeable=False`로 전송 거부 근거가 된다.

- **카나리 백스톱** (`ai_egress.py:109`). 콘텐츠 패턴만으로는 공개 지식 속 `example.com`과 실제 대상 도메인을 구분할 수 없으므로, **실행마다 대상 host를 고정밀 레지스트리에 등록**(계획 생성·실행 양쪽)해 새어 나간 경우에만 strict에서 차단한다.

- **AI는 서술만, 판정은 엔진이** (`ai_analyzer.py:579`). LLM이 반환한 outcome이 결정적 엔진 값과 다르면 reasoning/priority를 엔진 값으로 덮어쓰고 outcome을 엔진 값으로 강제한다 — **LLM 환각이 판정을 뒤집지 못한다**. 환각 RAG 참조도 유효 범위 정수만 수용.

- **strict 로컬 폴백 & 이중 게이트 임베딩** (`api.py:452`, `rag.py:206`). strict면 외부 `ai_verdict` 대신 로컬 `_local_verdict`(응답 근거 비반출)로 판정 모양을 구성. 임베딩은 `embeddings_allowed`(strict+외부면 즉시 None) + `_embed_batch`의 `guard`로 **이중 게이트**, 차단되면 **BM25 단독으로 계속 동작**.

- **하이브리드 검색 RRF** (`rag.py:652`). 의미검색(정규화 임베딩 내적=코사인)과 순수 파이썬 BM25를 각각 뽑아 정규화 RRF(`_RRF_K=60`)로 융합, 카테고리 용어 매칭으로 소폭 가산(매치당 +0.04, 최대 +0.15), 소스당 최대 2개로 독점 방지.

- **OOB 민팅 차단** (`oob.py:281`). blind(cmdi/ssrf/xxe) 확증용 OOB 호스트 발급을 **strict+공개(제3자) 수집기**(oast.fun 등)면 네트워크 이전에 차단하고 해당 블라인드 검사를 '미검증' 처리(사내 self-host interactsh는 허용).

- **모델 장애전환** (`model_routing.py:125`). 키가 있고 쿨다운이 끝난 후보만 순서대로 시도하되 **매 호출마다 egress guard 재검사**, 내부·외부 모델 혼합 금지(egress zone 2개면 거부, 저장 시점에도 중복 검사), 모델 호출만 failover하고 대상 HTTP는 재생하지 않는다.

**보안 노트(정직한 한계 포함).** 코드·docstring은 스스로 egress 스캐너를 "**심층 방어 2차 장치**"로 명시하고 1차 경계(비식별 구조·로컬 템플릿·로컬 임베딩)에 비중을 둔다 — "설정 하나로 모든 유출이 사라진다"고 과장하지 않는다. `ai_verdict`는 기본 ON이며 permissive에서 URL·본문까지 익명화하지는 않으므로 민감 대상은 로컬 모델 또는 strict 사용을 권장한다고 문서가 명시한다. 감사·사용량 로그에 **원문·API 키를 남기지 않는다**(축약 샘플·종류·지연·토큰만).

**테스트.** `test_ai_egress.py`(fail-closed·등급·카나리·네트워크 이전 차단), `test_public_shape.py`(값 미반출·타입만·unknown 거부), `test_oob_egress.py`, `test_model_routing.py`(혼합/중복 체인 거부·failover가 대상 HTTP 재생 안 함), `test_rag*.py`·`test_ai_privacy.py`.

---

### 4.4 발견·증거·보고·자산·인시던트 관리

> 핵심 파일: `agent_findings.py` · `agent_evidence_export.py` · `saved_evidence*.py` · `agent_incidents.py` · `finding_group_triage.py` · 프런트 `agent_coverage.js`·`agent_sitemap.js`·`agent_graph.js`

**목적.** 자율 검증 실행이 남긴 로컬 이벤트로부터 **발견(finding)을 결정론적·로컬로 도출**하고, 분류·보고·증거 보존·재검증·SIEM 인시던트 상관까지 다룬다. 외부에 추가 요청 없이(0 egress) 저장된 증거만 투영한다.

**핵심 로직.**

- **테이블 없는 안정적 `finding_id`** (`agent_findings.py:48`). `(run_id, category, endpoint_id, actor_id)`를 NUL로 결합해 sha256 앞 16자. **발견은 저장되는 엔티티가 아니라 verification 이벤트에서 매번 재도출되는 순수 함수 결과**이므로, 서버를 재시작해도 동일 id가 나온다(마이그레이션 불필요).

- **`build_findings` 폴딩** (`agent_findings.py:68`). verification만 처리하며, `evidence_ids` 중 실제 observation에 존재하는 것만 `refs`로 남기고 **refs가 비면 confirmed/suspicious라도 inconclusive로 강등**(`build_conclusion`과 동일 규칙). `(category,endpoint,actor)` 키로 묶어 verdict는 `_VERDICT_RANK`로만 상향, 일부 증거 누락이면 `incomplete_evidence` 표시. 주소는 `origin/path/query_keys`만(값·본문 제외).

- **append-only 분류 이력** (`agent_findings.py:124`). 사용자 분류는 별도 테이블이 아니라 `finding_update` 이벤트로 **추가만** 된다 — 모든 변경이 history로 보존되고 원본 발견 도출은 불변.

- **3-state 심각도 가드 `score_severity`** (`agent_findings.py:24`). verdict가 confirmed/suspicious가 아니면 클래스가 아무리 위험해도 무조건 `info`. 확증/의심일 때만 카테고리 기준 등급을 가져와 `low` 밑으로는 내리지 않는다 — **클래스는 '진짜라면 얼마나 나쁜가', verdict는 '얼마나 인정할까'**.

- **0-egress 로컬 리포트 `build_report_html`** (`agent_findings.py:163`). 순수 문자열 빌드. 모든 값은 `html.escape`, **스크립트·외부 리소스·응답 본문을 전혀 포함하지 않음**. 푸터에 "로컬 생성 보고서입니다. 외부 AI 및 대상 요청을 수행하지 않았습니다."를 명시.

- **증거 ZIP(요약 기본·raw 명시)** (`agent_evidence_export.py:31`). 메모리 BytesIO ZIP에만 쓰고, 기본은 request/response의 값·헤더·본문·URL을 모두 제외(요약만), `include_raw=True`는 선택 원본만 10MiB 한도 하에 포함.

- **불변 증거 보존 `preserve_finding`** (`saved_evidence.py:139`). `BEGIN IMMEDIATE`에서 발견을 재도출해 Pydantic 계약으로 검증, 지문이 같으면 쓰기 없이 멱등, 다르면 `expected_revision` 일치 시에만 새 버전(낙관적 동시성·`RunConflict`). `validate_proof`는 "위조가 아니라 손상·불일치"를 잡고, 미완결 발견 보존 금지·인증 헤더 거부. BLOB은 참조 공유 후 **마지막 참조 해제 시에만 GC**.

- **원자적 아카이브 가져오기** (`saved_evidence_archive.py:102`). ZIP 구성·크기·sha256·바운드·proof를 **전량 검증한 다음에야** 단일 트랜잭션으로 반영 — 변조 패키지는 부분 상태를 남기지 않고, 가져오기는 실행을 시작하지 않는다.

- **발견 그룹 정식 분류** (`finding_group_triage.py:27`). 구조적 그룹 `(asset,category,actor,input_shape)` 단위 분류를 낙관적 동시성으로 기록하되 **`finding_update`/`finding_index`를 건드리지 않아 per-run 판정 분포가 불변**.

- **읽기전용 인시던트 상관 `build_incident_trace`** (`agent_incidents.py:12`). 상태를 오직 연결 run의 현재 결론에서만 도출(미관측→unverified, 확증→reproduced…). **미관측을 해결로 표시하지 않고, 과거 확증은 플래그로만 보존**하며 보고서 자체는 증거로 쓰지 않는다.

- **클라이언트 전용 투영 뷰(대상 요청 0)** — 커버리지(`agent_coverage.js`)·사이트맵(`agent_sitemap.js`)·탐색 그래프(`agent_graph.js`)는 run 스냅샷만 읽어 그리며, **그래프 간선은 `step_id/request_id/evidence_ids/basis/plan_branch` 같은 '실제 링크'에서만** 파생(시간 인접을 인과로 오인하지 않음), 조건부 계획은 '예정 경로' 레인으로 분리. 백엔드와 동일한 미연결→inconclusive 규칙을 프런트에서도 적용.

**테스트.** `test_findings.py`(재시작 불변 id·강등·3-state 가드·리포트 0 요청), `test_saved_evidence.py`(멱등·GC·손상 fail-closed·변조 원자적 거부), `test_agent_incidents.py`(미관측≠해결·AI 0·본문 비반출), `test_finding_group_triage.py`(멤버 발견 불변) 등. 전부 `MockTransport`+합성 데이터.

---

### 4.5 SIEM 이벤트 트리아지 엔진

> 핵심 파일: `triage.py`(297줄) · `triage_statistics.py` · `triage_anomalies.py` · `triage_summary.py` · `triage_cve.py` · `triage_filter.py` · `triage_campaigns.py` · `triage_store.py` · 프런트 `triage.js`·`triage_workflow.js`

**목적.** 보안 장비가 쏟아내는 대량 SIEM 로그를 사람이 다 볼 수 없다는 현장 문제를 위한 **상태 없는(stateless) 로컬 규칙 기반 선별 엔진**. CSV·LOG·JSON을 올리면 **대상 요청 0·외부 AI 0**으로 파싱·통계·상관·CVE 인식·노이즈 필터링을 수행하고, '확인이 필요한' 소수만 능동 검증 엔진으로 인계한다.

**핵심 로직.**

- **다형 입력 파싱 + `_raw` 언랩** (`triage.py:235`). `[`=JSON 배열, 헤더 필드명 인식 시 CSV `DictReader`, 그 외 key=value. Splunk식 export가 원본 장비 로그를 `_raw`에 담으면 이를 다시 파싱해 **원본 장비값을 권위로 병합**(export 필드는 gap-fill만).

- **운영자 제외 규칙** (`triage.py:272`). `UDS_*_Block`(대소문자 무시)은 집계·검색·인계 어디에도 넣지 않는다(`UDS_*_Permit`·`Other_Block`은 유지).

- **출발지 실제 클라이언트 해석** (`triage.py:91`). 프록시/LB 뒤 센서를 고려해 우선순위로 IP를 뽑는다: 장비 해석 pre-NAT/true-client-ip(스푸핑 불가, 최우선) → XFF leftmost → 원문 헤더 XFF → base64 패킷캡처 XFF → 연결 src. `:port`·IPv6 zone·placeholder를 정규화해 한 출발지가 쪼개지지 않게 한다.

- **우선순위 버킷 + 혼재 격상** (`triage.py:194`). blocked→low, 단순 404+GET→low, 공격 카테고리/2xx 직접 파일탐색→review, 그 외→information. 같은 그룹(host+15분)에 **허용·차단이 혼재하면 전부 review로 격상**.

- **재검증 우선순위 `rank`(중요도≠우선순위)** (`triage_summary.py:30`). importance(high-impact 카테고리·장비 심각도·중요자산)와 **조사 순서 rank는 다르다**: high이고 '차단 안 됨/혼재'면 rank=0(최우선). 즉 '위험하지만 이미 차단된' 것보다 '위험하고 통과한' 것을 먼저 보게 한다. outcome에는 항상 "공격 성공 여부 미확인"을 덧붙인다.

- **이상 징후 7규칙 상관분석** (`triage_anomalies.py:18`). 시각 있는 이벤트만 (대상,15분)·(출발지,15분)로 버킷팅해 `scan_response`(404 3경로+200 성공) · `scan_to_attack` · `mixed_action` · `attack_errors`(5XX 3건↑) · `distributed_scan` · `sensitive_probe` · `multi_target_scan`을 찾고, **중요자산이면 priority를 high로 올려 high 우선 정렬**. 모든 finding은 outcome='공격 성공 여부 미확인'.

- **공격 계열 휴리스틱** (`triage_statistics.py:23`). `has_vuln`(CVE/제품 증거)이면 조기 return으로 '애플리케이션 공격'을 최우선, 이어 정보수집·네트워크·웹 순. **미확인 장비는 추정으로 IPS/WAF/IDS에 넣지 않는다**.

- **CVE 인식 — 요청 엔진 재사용(무반출)** (`triage_cve.py:63`). 장비 탐지명 정규식(고신뢰) + `analyzer._cve_identify_from_request`(요청 지문 추론, 중신뢰). **응답 본문이 필요 없는 '요청 전용' 지문**이라 로그 레코드에 그대로 적용, 원문/대상/AI 호출 없음.

- **노이즈 스크리닝(원본 보존)** (`triage_filter.py:81`). '기본 검증 뷰'만 제어하고 원본·통계·영향평가는 건드리지 않는다. IPS 차단·단순 4xx 제외하되 MIXED/중요자산은 항상 유지. 관측된 known 기술 목록이 있는데 거기에 없으면 `TECH_UNCONFIRMED`('기술 미관측은 부재의 증거가 아니다' 삼상태).

- **검증 준비 `prepare`** (`triage_planning.py:10`). URL 정규화(제어문자·길이·중복쿼리 거부) 후 IncidentEvent 생성, 실행 예산 산정, **`max_ai_calls=0` 못박음**. notice로 "현재 재현은 과거 침해 성공을 입증하지 않는다"를 명시. 준비 자체는 어떤 대상 요청도 보내지 않는다.

**데이터 흐름.** 라우터 `/analyze`는 스트리밍으로 받아(초과 시 413) `analyze`가 레코드→이벤트로 정규화하고 campaigns → attack_summary(내부에서 anomalies) → statistics → screening 순으로 조립, 결과에 **`target_requests=0`, `persisted=False`를 상수로 박는다**. 프런트는 전부 `textContent`로만 렌더(innerHTML 0건). 유일한 아웃바운드는 분석가가 UI에서 명시 확인한 `technology-probe`의 GET 1회로, `trust_env=False`·`follow_redirects=False`·본문 128KiB 상한·자격증명 포함 origin 거부로 강하게 제한된다.

**테스트.** `test_triage*.py` 10개 + Node CJS(`triage_workflow_test.cjs`). 벤더 action 매핑·`_raw` 언랩·출발지 해석·무상태성(persisted False)·7규칙·삼상태 필터·CVE 분리·캠페인 병합·TTL 격리를 커버. `grep`으로 프런트 `innerHTML` 0건·`textContent` 37건 확인.

---

### 4.6 프런트엔드 아키텍처 (바닐라 JS 단일 페이지 셸)

> 핵심 파일: `index.html`(1,275줄) · `app.js`(5,543줄) · `workspace.js` · `agent.js` · `agent_history.js` · `global_lookup.js` · `icons.js` · `style.css`+`workspace.css`

**목적.** 모든 작업 화면(요청 테스트·자율 검증·자산·발견·기록·이벤트 분석·일괄·설정)을 하나의 HTML 위에서 전환한다. **React·Vue·번들러·외부 CDN을 전혀 쓰지 않고** 순수 바닐라 JS와 CSS 변수만으로 — 오프라인/로컬 전용 보안 도구라는 성격(외부 의존 최소화, 감사 가능성)에 맞춘 선택이다(`index.html`의 `/static` 참조 23개, 외부 CDN 0).

**핵심 로직.**

- **`switchView` 뷰 전환** (`app.js:4508`). 허용 뷰 **화이트리스트**(10개)에 없으면 즉시 return(해시 주입 방어), `body.dataset.view` 교체 + 모든 `.view`/`.topbar-tab`에 `.active` 토글. **CSS만으로 패널을 보이고 감춰** DOM 교체 없이 전체 화면이 전환된다.

- **`syncWorkspace` + 해시 라우팅** (`workspace.js:14`/`404`). UI 상태(현재 뷰·선택 작업·상세 모드·필터)를 **URL 해시로 직렬화**해 뒤로가기·링크 공유로 복원하고, `restoreWorkspaceRoute`가 정규식으로 파싱해 `DOMContentLoaded`·`hashchange` 양쪽에서 동일 상태를 재구성한다. 보조 편의값(테마·상세 뷰·필터)만 localStorage.

- **`pollAgent` 경량 폴링** (`agent.js:1073`). **먼저 작은 `/status`를 받아 `updated`·`event_count`·`state`가 캐시와 같으면 큰 스냅샷을 다시 그리지 않고** 2초 재폴링만 예약, 변경 시에만 모드별 투영 엔드포인트(`/conclusion`·`/findings`·`/map`)를 받는다. 각 await 뒤 `id/mode` 가드로 **늦게 도착한 응답을 폐기**하고, 뷰 비활성 시 폴링 중단.

- **XSS 안전 렌더 규약 `uiNode`** (`workspace.js:6`). `createElement` + **`textContent` 전용** — 서버 응답(목표·URL·발견 내용 등 공격 표면 문자열)이 항상 데이터로만 삽입되고 마크업으로 해석되지 않는다. 예외는 `icons.js`의 **하드코딩된 신뢰 Lucide SVG**뿐(사용자 입력 미접촉).

- **CSS 변수 토큰 스왑 테마** (`workspace.js:45`). `data-theme` 한 속성으로 라이트/다크 전체 팔레트 전환, `color-scheme` 동기화로 네이티브 폼/스크롤바까지 일관. `style.css`(GitHub-dark 초기값) 다음에 `workspace.css`가 로드되어 라이트 기본 + `[data-theme=dark]` 재정의.

- **커서/오프셋 페이지네이션 + 지연 증거 로드**. 이벤트 기록은 커서 기반 50개씩, 전역 조회는 오프셋 기반에 `++state.seq` 토큰으로 경쟁 응답 폐기. **큰 본문은 목록에 싣지 않고 `<details>` 펼칠 때만 개별 엔드포인트로 지연 로드**.

**접근성.** `role=tablist/tab/tabpanel`, `aria-selected/controls/current`, 로빙 tabindex와 화살표/Home/End 키보드 내비게이션(`wireTabs`), `focus-visible`, `.sr-only`.

**테스트.** 셸의 DOM 동작 자체보다 **셸이 소비하는 API 계약**을 백엔드 테스트가 고정(`test_agent_graph_contract.py`·`test_agent_history.py`·`test_agent_global_lookup.py` 등). 순수 프런트 로직 중 `triage_workflow.js`(대상 URL '생성만, 전송 안 함'·GET 전용·자격증명 거부)는 Node CJS 테스트로 직접 검증.

---

## 5. 품질 · 운영 · 보안 태세

### 5.1 테스트 & CI

- **테스트** — pytest, `backend/tests/` 아래 `test_*.py` 98개 / 약 1,083개 함수. `conftest.py`가 `backend/`를 `sys.path`에 추가하고, autouse 픽스처로 `EVENTPROBE_TOKEN`을 제거해 TestClient가 401에 막히지 않게 한다. **모든 테스트는 순수 함수 단위로 네트워크 요청을 전혀 보내지 않아 100% 오프라인 실행**. 실행: `python -m pytest backend/tests -q`.
- **CI** — GitHub Actions `Main CI` 단일 워크플로, 3개 잡: **backend**(`compileall` → ruff `E9,F63,F7,F82` 치명 린트 → pytest) · **frontend**(`node --check app.js`) · **codeql**(python + javascript-typescript 매트릭스 보안 스캔).

### 5.2 설정 & 운영

- **실행** — `.venv/Scripts/python.exe backend/main.py`(기본 바인딩 `127.0.0.1:8000`, 로컬 전용). 네트워크로 열 때(`HOST=0.0.0.0`) `EVENTPROBE_TOKEN` 없이 바인딩하면 경고(무인 공격 프록시화 방지).
- **AI 공급자** — `NVIDIA_API_KEY`/`NVIDIA_MODEL`, 또는 공급자 무관 오버라이드 `AI_API_KEY`/`AI_MODEL`/`AI_BASE_URL`(AI_* 우선 → **코드 수정 없이 ollama/vLLM/LM Studio 로컬 모델 교체 가능**).
- **반출/기능 플래그** — `AI_EXPORT_MODE`(strict/permissive), `AI_INTERNAL_HOSTS`, `AI_VERDICT`(기본 on), `AI_RESPONSE_ANALYSIS`(기본 off, 켜면 응답 본문 클라우드 전송), OOB 관련 `OOB_*`, 보존 `AGENT_RETENTION_DAYS`(기본 0=무제한). 프롬프트는 `backend/prompts/*.md`로 분리돼 **재시작 없이 튜닝** 가능.
- **동시성** — 실행 엔진은 단일 프로세스, **SQLite가 FIFO 입장 제어를 소유**(`runtime_queue` BEGIN IMMEDIATE, `request_reservations` 예산 예약, `run_revisions` 낙관적 동시성). 보존 삭제는 `deletions` 감사 기록을 남긴다.

### 5.3 보안 태세 요약

| 위협 | 완화 |
|---|---|
| 외부 AI로의 데이터 유출 | 단일 chokepoint `guard` + fail-closed strict + 비식별 구조(값 미포함) + 로컬 템플릿/BM25 폴백 |
| 프롬프트 인젝션(관측 응답·RAG) | "untrusted-reference-data"로 명시, 범위 확장 권한 없음, 모델 산출물은 스키마 검증만(eval 금지) |
| 폭주 에이전트 | 요청 예산 전송 전 원자적 차감, 홉·AI 호출 상한, 승인 계획 만료·철회 |
| 중복 부작용(재개) | 완료 관측 없는 쓰기 재개 거부(`AmbiguousWrite`) |
| XSS(신뢰 불가 로그/응답) | 프런트 `textContent` 전용, 대상 URL href/src 미생성 |
| 자격증명 영속 | 저장·템플릿·플래너 입력에서 헤더 제거, 런타임 세션에만 |
| 무인 공격 프록시화 | 접근 토큰 가드(상수시간 비교·httponly 쿠키), 네트워크 공개 시 경고 |
| 안전 오판(거짓 음성) | 삼상태 판정, 검사 무효 시 '안전' 금지, 미연결 증거→inconclusive 강등 |

---

## 6. 포트폴리오 하이라이트 — 무엇을 강조할까

이 프로젝트에서 **엔지니어링 난이도·독창성이 높은 지점**은 다음과 같다(면접/리뷰 포인트).

1. **중앙 집중 반출 경계 설계** — "값을 지우는" 블랙리스트가 아니라 "허용된 구조만 생성"하는 `PublicRequestShape`, fail-closed 기본값, 두 chokepoint 수렴, 실행별 카나리 백스톱. 보안 요구(F1~F5)를 코드 구조로 번역한 사례.
2. **응답-블라인드 계획 DSL** — LLM이 돌려준 계획을 **eval 없이** 열거형 술어 네 종류로만 로컬 평가. prompt injection·RCE 표면을 설계 단계에서 제거.
3. **증거 유효성 규칙의 일관된 전파** — "미연결 증거 → inconclusive 강등"을 백엔드 결론·발견·보존·프런트 커버리지/사이트맵까지 **동일 규칙으로** 적용. 과대 주장을 한 줄이 아니라 아키텍처로 막음.
4. **차등 확증 오라클** — 독립 상수·순서를 반전한 2회차 교집합만 확증, 단발 신호는 의심으로 분리. 스캐너 신뢰도를 영향 오라클로 혼동하지 않음.
5. **테이블 없는 안정적 `finding_id`** — 발견을 저장하지 않고 이벤트에서 재도출 + sha256 안정 id로 마이그레이션 없이 재시작 간 분류·이력 보존.
6. **탐지-분류-검증 파이프라인** — 수동 트리아지(무반출 통계·상관)에서 능동 검증(에이전트)으로 이어지는 흐름을, 요청 엔진을 재사용하며 하나로 꿰맴.

> **표현 가이드.** 이 도구를 소개할 때는 '취약점을 찾아 성공시키는 공격 도구'가 아니라 **'인가된 범위에서 공격 시도를 재현해 증거로 검증하되, 성공·안전을 단정하지 않는 보수적 검증 플랫폼'**으로 설명하는 것이 코드의 실제 설계와 정확히 일치한다. 설계 비중이 공격 수행보다 **안전장치·증거·반출 통제**에 쏠려 있다는 점이 이 프로젝트의 차별점이다.

---

## 부록 A. 모듈 인덱스 (요약)

| 영역 | 대표 모듈 |
|---|---|
| 요청·응답 분석 | `analyzer.py` · `detectors.py` · `confirm.py` · `classify.py` · `categories.py` · `cve_matcher.py` · `test_validity.py` · `raw_http.py` · `xss_confirm.py` · `tlsscan.py` · `routers/api.py` |
| ARTEX 에이전트 | `agent.py` · `plan.py` · `agent_models.py` · `agent_outcome.py` · `agent_intent.py` · `agent_runtime_store.py` · `agent_runtime_lock.py` · `agent_sql.py` · `routers/agent.py`·`agent_history.py` |
| AI·반출·RAG | `ai_egress.py` · `public_shape.py` · `ai_analyzer.py` · `rag.py` · `oob.py` · `model_routing.py` · `model_store.py` · `ai_privacy.py` · `prompts.py` |
| 발견·증거 | `agent_findings.py` · `agent_evidence_export.py` · `saved_evidence*.py` · `agent_incidents.py` · `finding_group_triage.py` · `agent_assets.py` · `agent_archive.py` |
| SIEM 트리아지 | `triage.py` · `triage_statistics.py` · `triage_anomalies.py` · `triage_summary.py` · `triage_cve.py` · `triage_filter.py` · `triage_campaigns.py` · `triage_planning.py` · `triage_store.py` |
| 프런트엔드 | `app.js` · `workspace.js` · `agent*.js` · `global_lookup.js` · `triage*.js` · `icons.js` · `index.html` · `*.css` |

## 부록 B. 주요 환경변수

| 변수 | 기본 | 설명 |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8000` | 바인딩 주소/포트 |
| `EVENTPROBE_TOKEN` | (빈값=가드 off) | 접근 토큰(네트워크 공개 시 필수) |
| `AI_EXPORT_MODE` | strict(fail-closed) | 외부 반출 모드. permissive는 명시값만 |
| `AI_INTERNAL_HOSTS` | — | 사내 간주 호스트 추가 |
| `AI_API_KEY`/`AI_MODEL`/`AI_BASE_URL` | — | 공급자 무관 오버라이드(로컬 모델 교체) |
| `AI_VERDICT` | true | AI 종합 판정 서술 |
| `AI_RESPONSE_ANALYSIS` | false | 켜면 대상 응답 본문 클라우드 전송(유출 위험) |
| `OOB_ENABLED`/`OOB_SERVER`/`OOB_DOMAIN` | — | interactsh blind 확증 |
| `AGENT_RETENTION_DAYS` | 0 | 에이전트 실행 자동 삭제 기간(0=무제한) |

## 부록 C. 용어

- **삼상태 판정** — `confirmed`(확증) / `suspicious`(의심) / `inconclusive`(미확정). '안전(safe)'은 미해당(404/410)처럼 명확한 경우에만.
- **egress(반출)** — 외부(사외) 목적지로 데이터가 나가는 것. 사내/로컬은 반출로 보지 않음.
- **chokepoint** — 모든 외부 호출이 반드시 지나는 단일 지점(여기선 chat·embeddings 두 곳).
- **비식별 구조(PublicRequestShape)** — 원문 값 대신 필드 이름+타입+공격 신호 코드만 담아 외부로 보내는 요청 표현.
- **canary** — 실행마다 등록하는 대상 식별자. 비식별 경계를 빠져나온 유출을 strict에서 잡는 백스톱.

---

*이 문서는 `docs/portfolio-overview` 브랜치의 실제 소스를 `파일:라인` 단위로 교차검증하여 작성되었다. 수치·경로는 작성 시점(2026-11-27) 기준이며, 코드 변경 시 재검증이 필요하다.*
