import warnings
from dotenv import load_dotenv
import os

load_dotenv()

# API Keys (.env에서 불러오기)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
CLAUDE_API_KEY = os.getenv("CLAUDE_API_KEY")
HIBP_API_KEY = os.getenv("HIBP_API_KEY")
INTELX_API_KEY = os.getenv("INTELX_API_KEY")
NVD_API_KEY = os.getenv("NVD_API_KEY")  # 선택 — 없으면 무인증으로 동작 (rate limit 낮음)

# JWT (6-5a) — Access/Refresh 토큰 인증.
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
JWT_ACCESS_EXPIRES_MIN = int(os.getenv("JWT_ACCESS_EXPIRES_MIN", "30"))
JWT_REFRESH_EXPIRES_DAYS = int(os.getenv("JWT_REFRESH_EXPIRES_DAYS", "7"))

# 이메일 전송 (회원가입 이메일 인증 · 비밀번호 재설정) — Resend API 사용
RESEND_API_KEY = os.getenv("RESEND_API_KEY")
# 발송 주소 — 구매자(운영자)가 Resend 에서 인증한 도메인의 주소를 반드시 설정한다.
# 기본값 없음: 비워 두면 메일 발송이 실패하고 기동 시 경고가 출력된다.
SMTP_FROM = os.getenv("SMTP_FROM", "")
# 레거시 Gmail SMTP 설정 — 코드에서 미사용 (롤백 대비 .env 에 보존)
SMTP_EMAIL = os.getenv("SMTP_EMAIL")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:5000").rstrip("/")

# ── 운영자 정보 (약관·개인정보처리방침·알림 메일·문의 링크에 표시) ───────────────
# 서비스를 운영하는 사업자 정보. 실제 운영 전에 반드시 설정한다.
OPERATOR_NAME = os.getenv("OPERATOR_NAME", "").strip()      # 예: 주식회사 OOO
SUPPORT_EMAIL = os.getenv("SUPPORT_EMAIL", "").strip()      # 고객 문의 메일
PRIVACY_OFFICER = os.getenv("PRIVACY_OFFICER", "").strip()  # 개인정보 보호책임자 (성명/직책)
LEGAL_EFFECTIVE_DATE = os.getenv("LEGAL_EFFECTIVE_DATE", "").strip()  # 약관·방침 시행일 (예: 2027년 1월 1일)

_REQUIRED_KEYS = {
    "VIRUSTOTAL_API_KEY": VIRUSTOTAL_API_KEY,
    "TELEGRAM_BOT_TOKEN": TELEGRAM_BOT_TOKEN,
    "TELEGRAM_CHAT_ID": TELEGRAM_CHAT_ID,
    "CLAUDE_API_KEY": CLAUDE_API_KEY,
    "HIBP_API_KEY": HIBP_API_KEY,
    "INTELX_API_KEY": INTELX_API_KEY,
    "JWT_SECRET_KEY": JWT_SECRET_KEY,
}
for _name, _val in _REQUIRED_KEYS.items():
    if not _val:
        warnings.warn(f"[config] {_name} 가 설정되지 않았습니다. .env 파일을 확인하세요.", stacklevel=2)

# 운영자 정보·발송 주소 — 비어 있으면 화면/메일에 '미설정' 이 노출되므로 경고.
for _name, _val in {"SMTP_FROM": SMTP_FROM, "OPERATOR_NAME": OPERATOR_NAME,
                    "SUPPORT_EMAIL": SUPPORT_EMAIL,
                    "PRIVACY_OFFICER": PRIVACY_OFFICER,
                    "LEGAL_EFFECTIVE_DATE": LEGAL_EFFECTIVE_DATE}.items():
    if not _val:
        warnings.warn(f"[config] {_name} 가 설정되지 않았습니다. 운영 전에 .env 에 설정하세요.", stacklevel=2)

# DB 설정
DB_PATH = "security_data.db"

# HIBP 모니터링 대상 (.env 또는 직접 입력)
# 예: MONITORED_EMAILS=admin@company.com,hr@company.com
_raw_emails = os.getenv("MONITORED_EMAILS", "")
MONITORED_EMAILS: list[str] = [e.strip() for e in _raw_emails.split(",") if e.strip()]

# 예: MONITORED_DOMAINS=company.com,subsidiary.co.kr
_raw_domains = os.getenv("MONITORED_DOMAINS", "")
MONITORED_DOMAINS: list[str] = [d.strip() for d in _raw_domains.split(",") if d.strip()]

# 알림 설정
ALERT_INTERVAL = 3600  # 1시간마다 수집

# 위협 점수 기준 (KISA 등급)
# 0~19점   → 🟢 정상
# 20~39점  → 🔵 관심
# 40~59점  → 🟡 주의
# 60~79점  → 🟠 경계
# 80~100점 → 🔴 심각
# 경계값은 utils/kisa.py(cti_score_to_kisa)와 반드시 일치해야 한다 —
# 3차 주의-5: 대시보드 '관심'이 1점+ 로 갈라져 SIEM/PDF/알림(20점+)과
# 다른 기준을 쓰던 이원화 해소. 드리프트는 테스트가 가드.
THREAT_SCORE_CRITICAL = 80   # 🔴 심각
THREAT_SCORE_WARNING  = 60   # 🟠 경계
THREAT_SCORE_CAUTION  = 40   # 🟡 주의
THREAT_SCORE_INTEREST = 20   # 🔵 관심 (kisa.py 와 동일 경계)
# 0~19점                     🟢 정상

THREAT_SCORE_HIGH   = THREAT_SCORE_WARNING   # 경계 이상 → 즉시 알림
THREAT_SCORE_MEDIUM = THREAT_SCORE_CAUTION   # 주의 이상 → 일일 요약


