# 변경 기록

## 1.0.0 — 판매 패키지 (2026-11-27)

운영 버전의 소스를 판매·이전용으로 정리했습니다.

### 제거
- 토스페이먼츠 결제: 카드 등록·결제 성공/실패 라우트(`/billing/*`), 정기청구 배치와 스케줄 작업, 무료체험 이력,
  결제 실패 유예기간·자동 탈퇴, 결제 증빙 보관 테이블, 유예 배너, 결제 관련 약관·처리방침 조항
- 테스트 계정 결제 면제(`clients.is_test`) 기능
- 판매자 운영 DB 전용 1회성 마이그레이션·백필 스크립트 8종과 해당 테스트
- 판매자 내부 문서·감사 보고서, 판매자 연락처가 들어간 사용자 설명서 PDF

### 변경
- 접근 권한: 구독 상태 → 계정 활성 여부. 비활성화 시 웹 세션·JWT 모두 다음 요청부터 차단(`ACCOUNT_INACTIVE`)
- 자동 감시 대상: 활성 + 이메일 인증 계정
- 환영 메일: 이메일 인증 완료 시 발송. 사용자 설명서는 `WELCOME_MANUAL_PATH` 설정 시에만 첨부, 서명은 `OPERATOR_NAME`
- 알림 메일·텔레그램 링크: `APP_BASE_URL` 사용
- 약관·개인정보처리방침: 운영자 정보(`OPERATOR_NAME`, `SUPPORT_EMAIL`, `PRIVACY_OFFICER`, `LEGAL_EFFECTIVE_DATE`)를 설정에서 표시
- `SMTP_FROM` 기본값 제거 (발신 주소 필수 설정)
- systemd: 유닛 템플릿화, `roa-deep.service` → `roa-rose-web.service`, 기본 바인드 `127.0.0.1:5001`,
  상시 스케줄러 유닛 `roa-rose-scheduler.service` 추가, 치환 스크립트 `deploy/render_systemd.sh`
- `tldextract` 가 내장 Public Suffix List 스냅샷만 사용 (네트워크 불필요)
- 개발 가드 설치 스크립트의 운영 경로 판별을 `ROA_PROD_ROOT` 환경변수로

### 추가
- 문서: `README.md`, `docs/INSTALL.md`, `docs/CONFIGURATION.md`, `docs/ARCHITECTURE.md`, `docs/HANDOVER.md`, `deploy/INSTALL_SYSTEMD.md`
- `.env.example`: `FLASK_SECRET_KEY`, `FLASK_ENV`, 운영자 정보, `WELCOME_MANUAL_PATH`
- 회귀 테스트: 결제 제거(`test_payment_removed.py`), 판매자 정보 부재·운영자 설정(`test_operator_config.py`),
  systemd 템플릿(`test_deploy_systemd_units.py`)
