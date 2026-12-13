# roa-rose-architecture
# ROA-ROSE (v1.0.1)

**통합 사이버 위협 인텔리전스(CTI) 및 공격 표면 관리(ASM) 플랫폼**

외부 디지털 자산의 공격 표면을 자동으로 식별·진단하고, 다크웹·유출·취약점 인텔리전스를 AI로 상관분석하여 대응 플레이북과 컴플라이언스 리포트를 제공하는 B2B 보안 관제 솔루션입니다.

> **Note:** 본 레포지토리는 시스템 아키텍처 및 기술 명세 공유를 위한 문서 저장소입니다. 상용 배포 및 라이선스 보호를 위해 원본 소스코드는 비공개(`Private`)로 관리됩니다.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Collectors ["1. 위협 & 자산 수집 계층 (11+ Collectors)"]
        C1["CTI 수집기<br/>(HIBP, IntelX, Deepdark, VirusTotal)"]
        C2["ASM 공격표면 스캐너<br/>(Port, Endpoint, TLS, HTTP Prober)"]
        C3["브랜드·취약점 모니터<br/>(Phishing, Typosquatting, NVD CVE)"]
    end

    subgraph Guard ["보안 통제 (Security Controls)"]
        G1["Outbound Guard (SSRF 방어)<br/>민감정보 실시간 로그 마스킹"]
    end

    subgraph Analyzers ["2. 분석 & 상관관계 엔진 (Analyzers & AI)"]
        A1["AI 스캔 분석기 (Scan AI Analyzer)"]
        A2["상관관계 & 위험도 산출<br/>(Correlation Engine, Risk Calculator, ASM Risk)"]
        A3["표준 프레임워크 매핑<br/>(MITRE ATT&CK, KISA 권고 기준)"]
    end

    subgraph Delivery ["3. 대응, 리포팅 & 운영 자동화"]
        D1["웹 대시보드 & SIEM 연동<br/>(멀티테넌트 관리, 대응 플레이북)"]
        D2["컴플라이언스 PDF 리포트 생성<br/>(Compliance PDF Generator)"]
        D3["실시간 알림 & 자동화<br/>(Telegram/Email Alert, Systemd Timer, GCS 백업)"]
    end

    Collectors --> Guard --> Analyzers --> Delivery
```

---

## Core Features

### 1. 다중 위협 인텔리전스(CTI) & 공격 표면(ASM) 수집
* **외부 공격 표면(ASM) 진단:** 도메인 소유권 검증(`dns_verifier`) 후 포트 스캔(`port_scanner`), 숨겨진 엔드포인트 탐색(`endpoints_scanner`), TLS/SSL 인증서 점검(`tls_inspector`), HTTP 프로빙(`http_prober`)을 수행합니다.
* **유출 및 다크웹 모니터링:** Have I Been Pwned(`hibp_collector`), IntelX(`intelx_collector`), 다크웹(`deepdark_collector`), VirusTotal(`virustotal_collector`) API를 연동해 도메인 및 계정 유출 징후를 탐지합니다.
* **피싱 및 취약점 추적:** 유사 도메인(`typo_squatting_collector`), 피싱 사이트(`phishing_collector`), NVD 최신 취약점(`nvd_collector`)을 주기적으로 수집합니다.

### 2. AI 기반 분석 및 표준 프레임워크 매핑
* **AI 취약점·스캔 요약 (`scan_ai_analyzer.py`):** 수집된 비정형 보안 로그와 스캔 결과를 요약하고 대응 가이드를 도출합니다.
* **상관관계 분석 (`correlation_engine.py`) & 위험도 산출 (`risk_calculator.py`):** 개별 이벤트를 교차 검증하여 오탐을 줄이고 자산별 리스크 스코어를 계산합니다.
* **보안 표준 매핑:** 탐지된 위협을 **MITRE ATT&CK** 전술/기법 및 **KISA** 보안 권고 기준과 자동 연결합니다.

### 3. 대응 플레이북, SIEM 연동 및 리포팅
* **사고 대응 플레이북 (`playbook_routes.py`):** 위협 유형별 단계적 대응 절차를 워크플로우 형태로 제공합니다.
* **컴플라이언스 PDF 리포트 (`compliance_pdf.py`):** 보안 감사 증적 및 보고용 PDF 리포트를 자동 생성합니다.
* **멀티테넌트 & 실시간 알림:** 관리자/고객사 권한 분리, 이메일·텔레그램 즉시 경보 및 일일 요약(`send_daily_summary`) 발송을 지원합니다.

---

## Security & Engineering Design

* **Outbound Guard (`utils/outbound_guard.py`):** 스캔 대상 도메인·IP 검증 시 내부망(Private IP, Loopback, Metadata IP) 접근을 차단하여 SSRF 취약점을 방지합니다.
* **Log Masking (`utils/log_masking.py`):** API 키, 토큰, 비밀번호, 개인 식별 정보가 애플리케이션 로그에 평문으로 기록되지 않도록 마스킹 처리합니다.
* **Authentication & Access Control:** JWT 기반 인증, 이메일 검증, Rate Limiting, 관리자 계정 환경변수 분리를 적용했습니다.
* **Test Coverage (`tests/`):** 수집기 모킹, 상관관계 엔진, Outbound Guard 보안 검증, DB 마이그레이션 정합성 등 80개 이상의 단위·통합 테스트(`pytest`)를 포함합니다.
* **Deployment & Backup (`deploy/`, `scripts/`):** Linux `systemd` 서비스·타이머 유닛 파일과 Google Cloud Storage(GCS) 기반 DB 자동 백업 스크립트를 지원합니다.

---

## Project Structure

```text
roa-rose/
├── alerts/            # 이메일 및 텔레그램 실시간 위협/일일 요약 알림 모듈
├── analyzers/         # AI 스캔 분석, CVE 분석, 위험도 산출, 상관관계 분석 엔진
├── collectors/        # HIBP, IntelX, NVD, VT, 포트/TLS/엔드포인트/피싱 수집기 (11종)
├── deploy/            # Linux systemd 서비스·타이머 유닛 및 DB 백업 운영 가이드
├── docs/              # 시스템 아키텍처, 설치, 환경설정, 인수인계 문서
├── scripts/           # 스케줄 스캔 실행 및 GCS DB 자동 백업 스크립트
├── templates/         # 대시보드, SIEM, 플레이북, 고객사/관리자 웹 UI 템플릿
├── tests/             # 단위 테스트 및 DB·보안감사 통합 테스트 (80+ test files)
├── utils/             # Outbound Guard, 로그 마스킹, MITRE/KISA 매핑, PDF 생성기
├── app.py             # 메인 웹 애플리케이션 및 API 라우터
├── playbook_routes.py # 위협 대응 플레이북 워크플로우 라우터
├── scheduler.py       # 백그라운드 주기적 스캔 및 리포트 스케줄러
└── config.py          # 환경변수 및 보안 설정 관리
```

---

## Tech Stack
* **Backend:** Python, Web Framework, SQLite / RDBMS, JWT
* **Security & CTI:** NVD, Have I Been Pwned (HIBP), VirusTotal, IntelX, MITRE ATT&CK, KISA
* **AI & Reporting:** LLM Scan Analyzer, Automated PDF Generator
* **Infra & Testing:** Linux `systemd` (Service & Timer), Google Cloud Storage (GCS), `pytest`

---

