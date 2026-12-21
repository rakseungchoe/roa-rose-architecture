"""Flask 웹 대시보드.

실행: python app.py  → http://localhost:5000

- 관리자 계정 (ADMIN_USER / ADMIN_PASSWORD 환경변수 또는 .env 설정 필수)
    → 로그인 시 고객사 목록을 랜딩 페이지로 보여줌
    → 고객사 클릭 시 해당 고객사 위협 대시보드(조치 관리 포함)
- 고객사 계정 (clients.username / clients.password_hash)
    → 로그인 시 자기 회사 위협·권고사항·조치 현황 단일 페이지
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from threading import Thread

from pathlib import Path

from dotenv import dotenv_values, set_key

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from alerts.telegram_alert import _TYPE_ACTIONS, resolve_client_channel, send_alert, send_scan_alert
from alerts.email_alert import (
    send_domain_verified_email,
    send_find_id_email,
    send_immediate_email,
    send_welcome_email,
)
from analyzers.asm_risk import apply_asm_risk
from analyzers.cve_analyzer import analyze_scan_cves
from analyzers.risk_calculator import assess_scan_risk
from analyzers.scan_ai_analyzer import analyze_scan_with_claude
from collectors.endpoints_scanner import scan_endpoints_for_scan
from collectors.http_prober import probe_scan_http
from collectors.port_scanner import run_scan
from collectors.tls_inspector import inspect_scan_tls

# 능동 스캔 collector(http_prober/endpoints_scanner) 는 자체서명 자산 probe 를 위해
# verify=False 로 요청. urllib3 InsecureRequestWarning 만 silence — 다른 경고는 유지.
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from utils import api_response as api
from utils.dns_verifier import (
    DNSLookupError,
    is_valid_domain,
    resolve_txt,
    split_domains,
    verification_record_name,
    verification_record_value,
)
from utils.dtos import (
    AuthLoginRequest,
    CheckUsernameRequest,
    ScanListRequest,
    ScanStartRequest,
    SiemSearchRequest,
    SiemTimelineRequest,
    TargetRegisterRequest,
)
from utils.exceptions import (
    ConflictError,
    CustomException,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
)
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
    verify_jwt_in_request,
)
from flask_limiter import Limiter
from flask_limiter.errors import RateLimitExceeded
from flask_limiter.util import get_remote_address
from pydantic import ValidationError as PydanticValidationError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from config import (
    DB_PATH,
    LEGAL_EFFECTIVE_DATE,
    OPERATOR_NAME,
    PRIVACY_OFFICER,
    SUPPORT_EMAIL,
    JWT_ACCESS_EXPIRES_MIN,
    JWT_REFRESH_EXPIRES_DAYS,
    JWT_SECRET_KEY,
    THREAT_SCORE_CAUTION,
    THREAT_SCORE_CRITICAL,
    THREAT_SCORE_INTEREST,
    THREAT_SCORE_WARNING,
)
from utils.db_manager import (
    LOGIN_LOCK_MINUTES,
    LOGIN_MAX_FAILS,
    RESET_CODE_MINUTES,
    TOKEN_TYPE_PASSWORD_RESET,
    TOKEN_TYPE_VERIFY,
    VERIFY_CODE_MINUTES,
    add_client,
    authenticate_client,
    consume_auth_token,
    create_auth_token,
    register_auth_code_failure,
    get_client_by_email,
    get_client_by_id,
    count_running_scans_for_target,
    delete_client,
    delete_scan_target,
    find_target_by_customer_and_name,
    get_authorized_targets_by_customer,
    get_client_software,
    get_clients,
    get_latest_done_scan_for_target,
    get_lockout_remaining,
    get_timeline_events,
    get_scan_analysis,
    get_scan_full_detail,
    get_scan_results,
    get_scan_summary,
    get_scan_target,
    get_target_for_verification,
    get_vulnerabilities_by_scan,
    increment_verification_attempts,
    init_db,
    insert_refresh_token,
    is_email_taken,
    is_refresh_token_revoked,
    is_target_authorized,
    is_username_taken,
    mark_client_email_verified,
    mark_target_verified_if_pending,
    register_login_failure,
    register_scan_target,
    reset_login_attempts,
    revoke_refresh_token,
    search_events,
    update_client,
    update_client_password,
    update_threat_action,
)
from utils.email_sender import (
    EmailSendError,
    send_password_reset_email,
    send_verification_email,
)
from utils.file_manager import save_monthly_pdf
from utils.dns_resolver import resolve_a_records
from utils.kisa import cvss_severity, kisa_label
from utils.threat_evidence import build_threat_evidence
from utils.mitre import techniques_for_cwe

app = Flask(__name__)


def _flask_secret_key() -> str:
    """세션 서명용 SECRET_KEY — 운영에서 기본값 사용을 원천 차단.

    - FLASK_SECRET_KEY 가 설정돼 있으면 그 값을 사용.
    - 없을 때는 개발 환경(FLASK_ENV=development)에서만 임시 dev 키를 허용.
    - 운영 환경(FLASK_ENV!=development)에서 미설정이면 RuntimeError 로 기동 차단.
      (JWT_SECRET_KEY 와 동일한 안전 패턴)
    """
    key = (os.getenv("FLASK_SECRET_KEY") or "").strip()
    if key:
        return key
    if os.getenv("FLASK_ENV") == "development":
        return "dev-secret-change-me"
    raise RuntimeError(
        "FLASK_SECRET_KEY 환경변수가 설정되지 않았습니다. "
        "운영 환경에서는 반드시 설정해야 합니다 "
        "(개발 환경은 FLASK_ENV=development 로 임시 키 허용)."
    )


app.secret_key = _flask_secret_key()
app.permanent_session_lifetime = timedelta(minutes=30)

# 세션 쿠키 보안 플래그.
# - HTTPONLY: JS 접근 차단(XSS 대비)
# - SECURE: HTTPS 에서만 전송(개발 환경 예외)
# - SAMESITE=Lax: CSRF 완화
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = os.getenv("FLASK_ENV") != "development"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Cloudflare Tunnel → Gunicorn(127.0.0.1) 구조에서 X-Forwarded-For 첫 값 신뢰.
# Rate Limiter 의 IP 기반 key_func 가 정상 동작하려면 필수.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Rate Limiter (6-4) — IP 기반, 명시적 라우트만 적용 (default_limits 미설정).
# storage in-memory: TD-011 (5단계 후 Redis 전환 검토).
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri="memory://",
)

# JWT (6-5a) — Access/Refresh 토큰 인증.
app.config["JWT_SECRET_KEY"] = JWT_SECRET_KEY
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=JWT_ACCESS_EXPIRES_MIN)
app.config["JWT_REFRESH_TOKEN_EXPIRES"] = timedelta(days=JWT_REFRESH_EXPIRES_DAYS)
jwt = JWTManager(app)


@jwt.token_in_blocklist_loader
def _jwt_check_revoked(jwt_header, jwt_payload):
    """refresh token 만 DB blocklist 검사 (access 는 자연 만료 의존)."""
    if jwt_payload.get("type") != "refresh":
        return False
    return is_refresh_token_revoked(jwt_payload["jti"])


@jwt.unauthorized_loader
def _jwt_unauthorized(reason: str):
    return api.error("MISSING_TOKEN", "인증 토큰이 필요합니다.", status=401)


@jwt.invalid_token_loader
def _jwt_invalid(reason: str):
    return api.error("INVALID_TOKEN", "잘못된 토큰입니다.", status=401)


@jwt.expired_token_loader
def _jwt_expired(jwt_header, jwt_payload):
    return api.error("TOKEN_EXPIRED", "토큰이 만료되었습니다.", status=401)


@jwt.revoked_token_loader
def _jwt_revoked(jwt_header, jwt_payload):
    return api.error("TOKEN_REVOKED", "취소된 토큰입니다.", status=401)


@jwt.needs_fresh_token_loader
def _jwt_needs_fresh(jwt_header, jwt_payload):
    return api.error("FRESH_TOKEN_REQUIRED", "재인증이 필요합니다.", status=401)

from utils.logging_setup import setup_logging
setup_logging()

# 앱 기동 시 DB 스키마 마이그레이션 (email / email_verified / auth_tokens 등)
init_db()

logger = logging.getLogger(__name__)

# 동시 스캔 제한 — e2-micro RAM 제약. 5단계 라우트에서 가드.
SCAN_MAX_CONCURRENT = int(os.getenv("SCAN_MAX_CONCURRENT", "1"))


# ── 글로벌 에러 핸들러 (6-2) ─────────────────────────────────────────────────

# Flask abort/HTTPException → API 응답 코드 매핑.
_HTTP_STATUS_TO_CODE: dict[int, str] = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    429: "TOO_MANY_REQUESTS",
    500: "INTERNAL_ERROR",
}

_HTTP_DEFAULT_MESSAGE: dict[int, str] = {
    400: "잘못된 요청입니다.",
    401: "인증이 필요합니다.",
    403: "권한이 없습니다.",
    404: "리소스를 찾을 수 없습니다.",
    405: "허용되지 않은 메서드입니다.",
    409: "리소스가 이미 존재합니다.",
    429: "요청이 너무 많습니다.",
    500: "서버 오류가 발생했습니다.",
}


def _format_pydantic_errors(errors: list[dict]) -> list[dict]:
    """Pydantic v2 ValidationError.errors() → 단순화된 [{field, message}] 형식."""
    return [
        {"field": ".".join(str(p) for p in e.get("loc", ())),
         "message": e.get("msg", "")}
        for e in errors
    ]


# 6차 주의-12: 폼(웹 화면) 라우트는 429 를 JSON 대신 사람이 읽는 화면으로
# 돌려준다 — 로그인·가입·복구 화면에서 개발자용 JSON 이 그대로 보이던 문제.
# API 라우트(/api/*)는 기존 JSON 계약 유지.
_RATE_LIMIT_FORM_PAGES = {
    "login": "login.html",
    "register": "register.html",
    "verify_email": "verify_email.html",
    "verify_email_resend": "verify_email.html",
    "resend_verification": "resend_verification.html",
    "forgot_password": "forgot_password.html",
    "find_id": "find_id.html",
    "reset_password": "reset_password.html",
    "reset_password_resend": "reset_password.html",
}


@app.errorhandler(RateLimitExceeded)
def handle_rate_limit_exceeded(e: RateLimitExceeded):
    """Flask-Limiter 한계 초과 — 폼 라우트는 안내 화면, API 는 JSON.

    JSON: code=RATE_LIMIT_EXCEEDED, status=429, detail.limit 에 정책 문자열.
    """
    if (request.endpoint or "") == "delete_account":
        # 6차 참고-12: 탈퇴는 GET 템플릿이 없는 POST 전용 라우트라 폼 맵에
        # 넣을 수 없다. 원래 화면(설정)으로 돌려보낸다.
        flash("잠시 후 다시 시도해주세요. 짧은 시간에 요청이 너무 많았습니다.",
              "warning")
        return redirect(url_for("client_settings")), 429
    template = _RATE_LIMIT_FORM_PAGES.get(request.endpoint or "")
    if template and not request.path.startswith("/api/"):
        flash("잠시 후 다시 시도해주세요. 짧은 시간에 요청이 너무 많았습니다.",
              "warning")
        try:
            # 폼 템플릿이 기대하는 기본 컨텍스트(빈 값)를 함께 넘긴다 —
            # 없으면 Undefined 접근으로 렌더가 실패한다
            return render_template(template, form={}, email="",
                                   username=""), 429
        except Exception:
            # 템플릿이 컨텍스트 변수를 요구하는 등의 이유로 실패하면 로그인
            # 화면으로 회송 — JSON 노출보다는 사람이 읽을 수 있는 화면 우선
            app.logger.exception("rate limit 안내 화면 렌더 실패 (%s)",
                                 request.endpoint)
            return redirect(url_for("login"))
    return api.error(
        "RATE_LIMIT_EXCEEDED",
        "요청이 너무 많습니다. 잠시 후 다시 시도해주세요.",
        status=429,
        detail={"limit": str(e.description)},
    )


@app.errorhandler(PydanticValidationError)
def handle_pydantic_validation(e: PydanticValidationError):
    """Pydantic DTO 검증 실패 — code=VALIDATION_ERROR, status=400, detail.errors 에 필드별 정보."""
    return api.error(
        "VALIDATION_ERROR",
        "입력값이 유효하지 않습니다.",
        status=400,
        detail={"errors": _format_pydantic_errors(e.errors())},
    )


@app.errorhandler(CustomException)
def handle_custom_exception(e: CustomException):
    """도메인 예외 → ApiResponse error()."""
    return api.error(e.code, e.message, status=e.status, detail=e.detail)


@app.errorhandler(HTTPException)
def handle_http_exception(e: HTTPException):
    """abort()/HTTPException — API 라우트는 JSON, HTML 라우트는 기본 동작 유지."""
    if request.path.startswith("/api/"):
        status = e.code or 500
        code = _HTTP_STATUS_TO_CODE.get(status, "HTTP_ERROR")
        message = e.description or _HTTP_DEFAULT_MESSAGE.get(status, "HTTP 에러")
        return api.error(code, message, status=status)
    return e


@app.errorhandler(Exception)
def handle_unknown_exception(e: Exception):
    """미처리 예외 catch-all — API 라우트는 500 JSON, HTML 라우트는 기본 동작."""
    logger.exception("처리되지 않은 예외 — %s", request.path)
    if request.path.startswith("/api/"):
        return api.error("INTERNAL_ERROR", "서버 오류가 발생했습니다.", status=500)
    raise e


# ── CSRF ──────────────────────────────────────────────────────────────────────


def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


# 요청 스코프 조회 결과 sentinel — "조회 실패(판정 불가)" 를 "없음" 과 구분한다.
_LOOKUP_FAILED = object()


def _lookup_client(client_id) -> dict | None | object:
    """요청당 1회 고객 조회 — 실패 시 _LOOKUP_FAILED sentinel.

    게이트(before_request)·데코레이터·뷰가 각자 조회하던 것을 g 로 공유한다
    (게이트가 fail-open 으로 통과시킨 요청을 데코레이터가 무방비 재조회해
    그 자리에서 500 을 내던 문제 방지).
    """
    if not client_id:
        return None
    cache = getattr(g, "_client_lookup", None)
    if cache is not None and cache[0] == client_id:
        return cache[1]
    try:
        client = get_client_by_id(client_id)
    except Exception:
        app.logger.exception("고객 조회 실패 — 판정 불가 (client_id=%s)", client_id)
        client = _LOOKUP_FAILED
    g._client_lookup = (client_id, client)
    return client


def _client_access_allowed(client: dict | None) -> bool:
    """앱 이용(화면·API) 허용 여부 — 계정이 존재하고 활성(active=1)인 경우.

    로그인(login), 이메일 인증 직후 세션(verify_email), API 토큰 발급·갱신,
    매 요청 게이트가 공유하는 단일 기준이다. 관리자가 계정을 비활성화하면
    이미 발급된 세션·토큰도 다음 요청부터 차단된다.
    """
    if not client:
        return False
    return bool(client.get("active"))


def _establish_client_session(client: dict) -> bool:
    """고객 세션 생성 공용 경로 (login·verify_email). 반환: 접근 제한 여부.

    계정이 비활성이면 세션을 만들지 않고 True 를 반환한다 — 호출자는
    로그인 화면으로 돌려보낸다.
    """
    if not _client_access_allowed(client):
        return True
    session.permanent = True
    session["user"] = client["username"]
    session["role"] = "client"
    session["client_id"] = client["id"]
    session["company_name"] = client["company_name"]
    session["login_at"] = datetime.now().isoformat()  # N-f: 대시보드 '-' 방지
    return False


# 계정 상태와 무관하게 통과시키는 엔드포인트 (DB 조회 없음).
_ACCOUNT_GATE_ALLOWED_ENDPOINTS = frozenset({
    "logout", "login", "terms", "privacy", "static",
})


def _end_inactive_session():
    """비활성·삭제된 계정의 세션을 정리하고 로그인 화면(또는 API 403)으로 보낸다."""
    session.clear()
    if request.path.startswith("/api/"):
        return api.error(
            "ACCOUNT_INACTIVE",
            "비활성화되었거나 종료된 계정입니다. 관리자에게 문의해주세요.",
            status=403)
    flash("비활성화되었거나 종료된 계정입니다. 관리자에게 문의해주세요.",
          "warning")
    return redirect(url_for("login"))


@app.before_request
def _account_access_gate():
    """고객 세션의 계정 상태를 매 요청 재검사 — 웹 2차 방어.

    로그인 시점 판정만으로는 세션 유지 중 계정이 비활성화·삭제돼도 이미
    발급된 세션이 계속 통과한다. API 경로의 _enforce_jwt_account_active 와
    동일 원칙으로 매 요청 _client_access_allowed 를 재평가한다.
    """
    if session.get("role") != "client":
        return None
    endpoint = request.endpoint or ""
    if endpoint in _ACCOUNT_GATE_ALLOWED_ENDPOINTS:
        return None
    client = _lookup_client(session.get("client_id"))
    if client is _LOOKUP_FAILED:
        # 조회 불가 = 판정 불가. 1차(로그인 시점 판정)는 이미 통과한 상태이므로
        # 통과시키고 다음 요청에 재평가한다.
        return None
    if _client_access_allowed(client):
        return None
    return _end_inactive_session()


@app.before_request
def csrf_protect():
    # 5단계 라우트는 CSRF 미적용. 6단계 JWT 도입 시 이 분기 제거.
    # 6-5a: /api/auth/* 도 JWT (Authorization 헤더) 사용 — CSRF 영향 없음.
    if request.path.startswith("/api/scan/") or request.path.startswith("/api/auth/"):
        return
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        expected = session.get("_csrf_token")
        if not expected or not sent or not secrets.compare_digest(sent, expected):
            abort(400, description="CSRF 토큰이 유효하지 않습니다.")


@app.before_request
def refresh_session():
    """매 요청마다 세션 만료 타이머 갱신 (idle 30분)."""
    if session.get("user"):
        session.permanent = True
        session.modified = True


# ── 비밀번호 정책 ──────────────────────────────────────────────────────────────

PASSWORD_RE = re.compile(
    r"^(?=.*[A-Za-z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]).{8,}$"
)
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
IPV4_RE = re.compile(
    r"^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}$"
)


def is_strong_password(pw: str) -> bool:
    return bool(pw) and bool(PASSWORD_RE.match(pw))


def is_valid_email(value: str) -> bool:
    return bool(value) and bool(EMAIL_RE.match(value))


def is_valid_ipv4(value: str) -> bool:
    return bool(value) and bool(IPV4_RE.match(value))


ENV_PATH = Path(__file__).resolve().parent / ".env"


ADMIN_USER = os.getenv("ADMIN_USER", "admin")


def _load_admin_password() -> str:
    """관리자 비밀번호를 환경변수 또는 .env에서 읽고, 없으면 기동을 중단한다."""
    env_pw = os.getenv("ADMIN_PASSWORD")
    if env_pw is None:
        try:
            env_pw = (dotenv_values(str(ENV_PATH)) or {}).get("ADMIN_PASSWORD")
        except OSError:
            env_pw = None
    if env_pw is None or not env_pw.strip():
        raise RuntimeError(
            "ADMIN_PASSWORD must be set to a non-empty value in the environment or .env"
        )
    return env_pw


ADMIN_PASSWORD = _load_admin_password()


def _current_admin_password() -> str:
    """관리자 비밀번호의 현재 값 — .env 파일을 매 인증 시점에 재조회 (W-2).

    admin_change_password 는 요청을 처리한 gunicorn 워커의 전역/환경변수만
    갱신할 수 있어, 다른 워커는 재시작 전까지 옛 값을 계속 봤다 ("즉시 적용"
    안내와 불일치). .env 파일을 단일 진실 소스로 삼아 모든 워커가 인증
    시점에 같은 값을 읽는다. .env 미존재/키 부재 시 검증된 기동 시 설정을 유지한다.
    """
    try:
        env_values = dotenv_values(str(ENV_PATH)) or {}
        if "ADMIN_PASSWORD" in env_values:
            env_pw = env_values["ADMIN_PASSWORD"]
            if env_pw is None or not env_pw.strip():
                raise RuntimeError("ADMIN_PASSWORD in .env must not be empty")
            return env_pw
    except OSError:
        pass
    return ADMIN_PASSWORD

GRADES = [
    ("critical", "🔴 심각", THREAT_SCORE_CRITICAL, 101),
    ("warning", "🟠 경계", THREAT_SCORE_WARNING, THREAT_SCORE_CRITICAL),
    ("caution", "🟡 주의", THREAT_SCORE_CAUTION, THREAT_SCORE_WARNING),
    ("interest", "🔵 관심", THREAT_SCORE_INTEREST, THREAT_SCORE_CAUTION),
    ("normal", "🟢 정상", 0, THREAT_SCORE_INTEREST),
]

ACTION_LABELS = {
    "pending": "미조치",
    "completed": "조치완료",
}

TYPE_LABELS = {
    "ransomware": "랜섬웨어",
    "cve": "CVE",
    "infostealer": "인포스틸러",
    "phishing": "피싱",
    "url": "피싱/악성 URL",
    "telegram_threat": "텔레그램 위협",
    "discord_threat": "디스코드 위협",
    "forum": "포럼 게시",
    "darkweb_market": "다크웹 마켓",
    "maas": "MaaS",
    "rat": "RAT",
    "exploit": "익스플로잇",
    "defacement": "디페이스먼트",
    "email_breach": "이메일 유출(HIBP)",
    "domain_breach": "도메인 유출(HIBP)",
}

# HIBP DataClasses → 한글 라벨 (상세보기 모달에서 사용)
HIBP_DATA_CLASS_KOR = {
    "Email addresses": "이메일 주소",
    "Passwords": "비밀번호",
    "Password hints": "비밀번호 힌트",
    "Names": "이름",
    "Usernames": "사용자명",
    "Phone numbers": "전화번호",
    "Physical addresses": "주소",
    "Geographic locations": "위치 정보",
    "Dates of birth": "생년월일",
    "Genders": "성별",
    "IP addresses": "IP 주소",
    "Credit cards": "신용카드 정보",
    "Banking": "금융 정보",
    "Financial transactions": "금융 거래 내역",
    "Government issued IDs": "정부발행 신분증",
    "Social security numbers": "주민등록번호",
    "Private messages": "사설 메시지",
    "Health records": "건강 기록",
    "Job titles": "직책",
    "Employers": "고용주",
    "Sexual orientations": "성적 지향",
    "Religions": "종교",
    "Security questions and answers": "보안질문/답변",
    "Auth tokens": "인증 토큰",
    "Device information": "기기 정보",
}


def _extract_hibp_breach_info(threat_type: str | None, raw_data_str: str | None) -> dict | None:
    """HIBP raw_data 에서 유출 데이터 종류 / 침해 사이트 / 요약 정보를 추출."""
    if threat_type not in ("email_breach", "domain_breach"):
        return None
    if not raw_data_str:
        return None
    try:
        raw = json.loads(raw_data_str)
    except Exception:
        return None

    info: dict = {"data_classes": [], "breach_names": [], "summary": ""}

    breaches = raw.get("breaches") or []
    if breaches:
        seen_classes: list[str] = []
        seen_set: set[str] = set()
        for b in breaches:
            for cls in b.get("DataClasses", []) or []:
                label = HIBP_DATA_CLASS_KOR.get(cls, cls)
                if label not in seen_set:
                    seen_set.add(label)
                    seen_classes.append(label)
            name = b.get("Name") or b.get("Title")
            if name and name not in info["breach_names"]:
                info["breach_names"].append(name)
        info["data_classes"] = seen_classes
        info["summary"] = f"총 {len(breaches)}건의 침해 사이트에서 유출 확인"

    breached_emails = raw.get("breached_emails") or {}
    if breached_emails:
        for breach_list in breached_emails.values():
            for name in breach_list or []:
                if name and name not in info["breach_names"]:
                    info["breach_names"].append(name)
        info["summary"] = (
            f"도메인 내 이메일 {len(breached_emails)}개가 "
            f"{len(info['breach_names'])}개 침해 사이트에서 유출 확인"
        )

    if not (info["data_classes"] or info["breach_names"] or info["summary"]):
        return None
    return info


def grade_of(score: float | None) -> str:
    if score is None:
        return "normal"
    for key, _, low, high in GRADES:
        if low <= score < high:
            return key
    return "normal"


def grade_label(key: str) -> str:
    for k, label, _, _ in GRADES:
        if k == key:
            return label
    return key


def needs_action(grade: str) -> bool:
    return grade in ("critical", "warning")


def effective_recommendation(recommendation: str | None, threat_type: str | None) -> str:
    """analysis 저장 권고가 없으면 유형별 기본 권고로 폴백 (텔레그램 일일 요약과 동일)."""
    if recommendation and recommendation.strip():
        return recommendation
    fallback = _TYPE_ACTIONS.get(threat_type or "")
    if fallback:
        return "\n".join(fallback[:5])
    return "보안 담당자 확인 권고"


def db_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # R-11: 스케줄러 ThreadPool(10) 과 장기 쓰기가 겹칠 때 "database is locked"
    # 방지 — 기본 5초 대신 30초 대기 (WAL 이라 락 경합 자체는 짧게 끝난다).
    conn.execute("PRAGMA busy_timeout = 30000")
    # TD-022 일관: db_manager._connect 와 동일하게 FK 강제. SQLite 는 연결마다
    # 기본 OFF 라 이 연결로 실행되는 DELETE 에서 CASCADE 가 무시되는 구멍을 막는다.
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def delete_client_data(client_id: int) -> None:
    """회원탈퇴 시 해당 고객사와 종속 데이터 전부 삭제.

    TD-022: db_manager.delete_client 로 통합 — events/scans/scan_targets/refresh_tokens 포함.
    """
    delete_client(client_id)


# ── 인증 ─────────────────────────────────────────────────────────────────────


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def client_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "client":
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            abort(403)
        return view(*args, **kwargs)

    return wrapped


# ── JWT 데코레이터 (6-5b) — API 라우트 전용 ──────────────────────────────────

def _enforce_jwt_account_active(claims: dict) -> None:
    """JWT 요청마다 계정 활성 상태 재검사 — 2차 방어.

    발급 시점 게이트(api_auth_login/refresh)는 1차 방어일 뿐, 이미 발급된
    access token 은 계정이 비활성화돼도 만료 전까지 유효하다. 매 요청
    재확인해 비활성화 즉시 다음 요청부터 차단한다. 판정 기준은 세션
    게이트와 동일(_client_access_allowed). admin 토큰은 검사 대상이 아니다.
    """
    if claims.get("role") != "client":
        return
    client = _lookup_client(claims.get("client_id"))
    if client is _LOOKUP_FAILED:
        return                                    # 판정 불가 → 통과 (fail-open)
    if not _client_access_allowed(client):
        raise ForbiddenError(
            "비활성화되었거나 종료된 계정입니다. 관리자에게 문의해주세요.",
            code="ACCOUNT_INACTIVE",
        )


def jwt_login_required(view):
    """API 라우트 — JWT access token 필수 + 매 요청 계정 상태 재검사."""
    @wraps(view)
    @jwt_required()
    def wrapped(*args, **kwargs):
        _enforce_jwt_account_active(get_jwt())
        return view(*args, **kwargs)
    return wrapped


def jwt_admin_required(view):
    """API 라우트 — JWT access token + claims['role'] == 'admin' 강제."""
    @wraps(view)
    @jwt_required()
    def wrapped(*args, **kwargs):
        claims = get_jwt()
        if claims.get("role") != "admin":
            raise ForbiddenError("관리자 권한이 필요합니다.")
        return view(*args, **kwargs)
    return wrapped


def siem_auth_required(view):
    """SIEM API 전용 인증 — Bearer JWT 우선, Flask 세션 fallback.

    웹 UI(세션 쿠키) + 외부 클라이언트(JWT) 양쪽 지원.
    `g.siem_role`, `g.siem_client_id` 설정 → 라우트는 g 에서 읽음.

    인증 실패 시 UnauthorizedError(401).
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            verify_jwt_in_request()
            claims = get_jwt()
            # 토큰 경로도 매 요청 계정 상태 재검사 (세션 경로는
            # _account_access_gate 가 담당)
            _enforce_jwt_account_active(claims)
            g.siem_role = claims.get("role")
            g.siem_client_id = claims.get("client_id")
        elif session.get("user"):
            g.siem_role = session.get("role")
            g.siem_client_id = session.get("client_id")
        else:
            raise UnauthorizedError("로그인이 필요합니다.")
        return view(*args, **kwargs)
    return wrapped


def active_account_required(view):
    """client_required 위에 얹어 계정 활성 상태까지 검사.

    - 관리자는 403 (고객 전용 화면)
    - 비활성·삭제된 계정 → 세션 정리 후 로그인 화면
    """
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "client":
            if not session.get("user"):
                return redirect(url_for("login", next=request.path))
            abort(403)
        # 게이트(before_request)가 이미 조회한 결과를 g 로 공유한다.
        client = _lookup_client(session.get("client_id"))
        if client is _LOOKUP_FAILED:
            return view(*args, **kwargs)          # 판정 불가 → 통과
        if _client_access_allowed(client):
            return view(*args, **kwargs)
        return _end_inactive_session()

    return wrapped


@app.context_processor
def inject_globals():
    return {
        "role": session.get("role"),
        "grade_labels_map": {k: label for k, label, *_ in GRADES},
        "action_labels": ACTION_LABELS,
        "type_labels": TYPE_LABELS,
        "csrf_token": get_csrf_token,
        # 운영자 정보 (.env) — 약관·방침·문의 링크. 미설정이면 템플릿이
        # '미설정' 표시를 노출해 운영 전 설정 누락을 드러낸다.
        "operator_name": OPERATOR_NAME,
        "support_email": SUPPORT_EMAIL,
        "privacy_officer": PRIVACY_OFFICER,
        "legal_effective_date": LEGAL_EFFECTIVE_DATE,
    }


def _collect_list(field: str) -> list[str]:
    """+ 버튼 방식: 같은 name으로 들어오는 여러 값을 수집하고, 콤마/줄바꿈 입력도 호환."""
    raw_values = request.form.getlist(field)
    items: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        for piece in raw.replace("\n", ",").split(","):
            v = piece.strip()
            if v and v not in seen:
                seen.add(v)
                items.append(v)
    return items


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])  # 3차 주의-3: 인증메일 폭주 방지
def register():
    if request.method == "POST":
        company_name = request.form.get("company_name", "").strip()
        email = request.form.get("email", "").strip()
        email_domains_raw = _collect_list("email_domain")   # 폼 재표시용 (사용자 입력 보존)
        email_domains = split_domains(",".join(email_domains_raw))  # 정규화된 dual-write 값
        ip_list = _collect_list("ip_list")
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")

        # 대표 도메인 + email_domain 컬럼 모두 정규화된 도메인 사용
        primary_email_domain = email_domains[0] if email_domains else None
        domain = primary_email_domain
        email_domain_value = ",".join(email_domains) if email_domains else None

        form_state = {
            "company_name": company_name,
            "username": username,
            "email": email,
            "email_domain_list": email_domains_raw,
            "ip_list_list": ip_list,
        }

        invalid_ip = next((ip for ip in ip_list if not is_valid_ipv4(ip)), None)
        invalid_domain = next(
            (d for d in email_domains if not is_valid_domain(d)), None)

        if not company_name or not username or not password or not email:
            flash("고객사명, 아이디, 이메일, 비밀번호는 필수입니다.", "danger")
        elif len(username) < 3:
            # N-e: 화면(minlength=3)과 동일 기준을 서버도 강제
            flash("아이디는 3자 이상이어야 합니다.", "danger")
        elif not is_valid_email(email):
            flash("올바른 이메일 형식이 아닙니다.", "danger")
        elif not is_strong_password(password):
            flash("비밀번호는 영문+숫자+특수문자 포함 8자 이상이어야 합니다.", "danger")
        elif password != password_confirm:
            flash("비밀번호 확인이 일치하지 않습니다.", "danger")
        elif not email_domains:
            flash("모니터링 대상 이메일 도메인을 최소 1개 이상 입력해주세요.", "danger")
        elif invalid_domain:
            flash(f"올바른 도메인 형식이 아닙니다: {invalid_domain}", "danger")
        elif not ip_list:
            flash("모니터링 대상 IP를 최소 1개 이상 입력해주세요.", "danger")
        elif invalid_ip:
            flash(f"올바른 IPv4 주소 형식이 아닙니다: {invalid_ip}", "danger")
        elif username == ADMIN_USER:
            # W-6: 중복확인 API(api_check_username)의 reserved 판정과 동일한
            # 검증을 서버 제출 경로에도 강제 — 중복확인 생략 제출로 관리자
            # 아이디 가입(로그인 라우트의 admin 분기와 계정 혼선)을 차단.
            flash("사용할 수 없는 아이디입니다.", "danger")
        elif is_username_taken(username):
            flash("이미 사용 중인 아이디입니다.", "danger")
        elif is_email_taken(email):
            flash("이미 사용 중인 이메일입니다.", "danger")
        else:
            try:
                client_id = add_client(
                    company_name,
                    domain=domain,
                    ip_list=ip_list,
                    email_domain=email_domain_value,
                    username=username,
                    password=password,
                    email=email,
                    email_verified=0,  # 이메일 인증 전까지 로그인 불가
                    scan_target_domains=email_domains,  # 단일 트랜잭션 dual-write
                )
            except sqlite3.IntegrityError:
                flash("이미 사용 중인 아이디입니다.", "danger")
                return render_template("register.html", form=form_state)
            except sqlite3.Error:
                # R-4: WAL 잠금 등 그 외 DB 오류 — 500 대신 안내 후 폼 재표시
                app.logger.exception("회원가입 DB 오류 (add_client)")
                flash("일시적인 오류로 가입에 실패했습니다. 잠시 후 다시 시도해주세요.", "danger")
                return render_template("register.html", form=form_state)

            code = create_auth_token(client_id, TOKEN_TYPE_VERIFY, VERIFY_CODE_MINUTES)

            # 메일 발송 성공 여부와 관계없이 인증 대기 세션을 먼저 생성
            session["pending_verify_client_id"] = client_id
            session["pending_verify_email"] = email

            try:
                send_verification_email(email, company_name, code)
            except EmailSendError as e:
                app.logger.error("인증 메일 발송 실패 (client_id=%s): %s", client_id, e)
                flash(
                    "회원가입은 완료됐지만 인증번호 발송에 실패했습니다. "
                    "메일 설정을 확인한 뒤 인증번호 재발송을 눌러주세요.",
                    "warning",
                )
                return redirect(url_for("verify_email"))
            flash(
                f"'{email}' 로 6자리 인증번호를 발송했습니다. 10분 내에 입력해주세요.",
                "success",
            )
            return redirect(url_for("verify_email"))
        return render_template("register.html", form=form_state)
    return render_template("register.html", form={})


CODE_RE = re.compile(r"^\d{6}$")


@app.route("/verify-email", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])  # 3차 주의-2: 코드 브루트포스 방지
def verify_email():
    client_id = session.get("pending_verify_client_id")
    if not client_id:
        flash("인증 세션이 없습니다. 이메일을 입력해 인증번호를 다시 받아주세요.", "warning")
        return redirect(url_for("resend_verification"))

    email = session.get("pending_verify_email", "")

    if request.method == "POST":
        code = request.form.get("code", "").strip().replace(" ", "")
        if not CODE_RE.match(code):
            flash("인증번호는 6자리 숫자입니다.", "danger")
            return render_template("verify_email.html", email=email)
        consumed = consume_auth_token(code, TOKEN_TYPE_VERIFY, client_id)
        if not consumed:
            # 3차 주의-2: 누적 실패 시 코드 무효화 — 브루트포스 차단
            if register_auth_code_failure(client_id, TOKEN_TYPE_VERIFY):
                flash("인증번호를 여러 번 잘못 입력해 무효화되었습니다. "
                      "재발송 버튼을 눌러 새 인증번호를 받아주세요.", "danger")
            else:
                flash("인증번호가 올바르지 않거나 만료되었습니다. 재발송 버튼을 눌러 새 인증번호를 받아주세요.", "danger")
            return render_template("verify_email.html", email=email)
        mark_client_email_verified(consumed)
        session.pop("pending_verify_email", None)
        client_row = get_client_by_id(client_id)
        # 가입 완료(이메일 인증) 시점에 웰컴 메일 1회 — best-effort, 실패해도
        # 인증 흐름을 막지 않는다 (send_welcome_email 은 예외를 전파하지 않음).
        send_welcome_email(client_id)
        # 로그인과 동일한 공용 경로로 세션 생성 (계정 활성 판정 포함).
        session.pop("pending_verify_client_id", None)
        if _establish_client_session(client_row):
            flash("이메일 인증이 완료되었습니다. 계정이 비활성 상태라 "
                  "관리자 활성화 후 로그인할 수 있습니다.", "warning")
            return redirect(url_for("login"))
        flash("이메일 인증이 완료되었습니다.", "success")
        return redirect(url_for("client_home"))

    return render_template("verify_email.html", email=email)


@app.route("/verify-email/resend", methods=["POST"])
@limiter.limit("10/minute")
def verify_email_resend():
    client_id = session.get("pending_verify_client_id")
    if not client_id:
        flash("인증 세션이 없습니다. 이메일을 입력해 인증번호를 다시 받아주세요.", "warning")
        return redirect(url_for("resend_verification"))

    client = get_client_by_id(client_id)
    if not client or client.get("email_verified"):
        session.pop("pending_verify_client_id", None)
        session.pop("pending_verify_email", None)
        flash("추가 인증이 필요하지 않습니다. 로그인해주세요.", "info")
        return redirect(url_for("login"))

    code = create_auth_token(client_id, TOKEN_TYPE_VERIFY, VERIFY_CODE_MINUTES)
    try:
        send_verification_email(client["email"], client["company_name"], code)
        flash("새 인증번호를 발송했습니다. 10분 내에 입력해주세요.", "success")
    except EmailSendError as e:
        app.logger.error("인증 메일 재발송 실패: %s", e)
        flash("인증번호 발송에 실패했습니다. 잠시 후 다시 시도해주세요.", "danger")
    return redirect(url_for("verify_email"))


@app.route("/resend-verification", methods=["GET", "POST"])
@limiter.limit("10/minute")
def resend_verification():
    """세션이 없는 상태(예: 다른 브라우저)에서 이메일로 인증번호를 재요청."""
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        client = get_client_by_email(email) if is_valid_email(email) else None
        if client and not client.get("email_verified"):
            code = create_auth_token(client["id"], TOKEN_TYPE_VERIFY, VERIFY_CODE_MINUTES)
            try:
                send_verification_email(email, client["company_name"], code)
            except EmailSendError as e:
                app.logger.error("인증 메일 재발송 실패: %s", e)
            else:
                session["pending_verify_client_id"] = client["id"]
                session["pending_verify_email"] = email
                flash("6자리 인증번호를 발송했습니다. 10분 내에 입력해주세요.", "success")
                return redirect(url_for("verify_email"))
        # 계정 존재 여부 누출 방지 — 실패 시 동일 메시지
        flash(
            "입력하신 이메일이 가입되어 있고 아직 인증되지 않았다면 인증번호가 발송됩니다.",
            "info",
        )
        return redirect(url_for("login"))
    return render_template("resend_verification.html")


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("10/minute")
def forgot_password():
    """비밀번호 찾기 — 아이디+이메일이 모두 같은 계정에 매칭될 때만 인증번호 발송.

    원래 설계(아이디+이메일 이중 확인) 복원. 아이디 찾기(/find-id)는 이메일
    단일 확인이 맞고, 비밀번호 찾기는 두 값 모두 요구한다.
    어느 값이 틀렸는지와 무관하게 동일 문구로 응답한다 — 이메일 열거 방지
    원칙 유지 + 아이디 필드 추가가 새 열거 벡터가 되지 않게 한다.
    """
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        client = get_client_by_email(email) if is_valid_email(email) else None
        matched = (
            client is not None
            and client.get("active")
            and bool(username)
            and username == (client.get("username") or "")
        )
        if matched:
            code = create_auth_token(
                client["id"], TOKEN_TYPE_PASSWORD_RESET, RESET_CODE_MINUTES
            )
            try:
                send_password_reset_email(email, client.get("username") or "", code)
            except EmailSendError as e:
                app.logger.error("비밀번호 재설정 메일 발송 실패: %s", e)
            # 계정 존재 여부 노출 방지를 위해 세션은 항상 세팅하되,
            # 실제 client_id가 없으면 저장하지 않음 (잘못된 입력으로 들어온 경우 코드 입력해도 실패)
            session["pending_reset_client_id"] = client["id"]
            session["pending_reset_email"] = email
        else:
            # 불일치(아이디/이메일 어느 쪽이든) — 세션을 비워 두고 결과 페이지로
            # 이동. 코드 제출 시 무조건 실패.
            session.pop("pending_reset_client_id", None)
            session["pending_reset_email"] = email
        flash(
            "입력하신 아이디와 이메일이 일치하는 계정이 있다면 재설정 인증번호가 "
            "발송됐습니다. 메일함(스팸함 포함)을 확인해주세요.",
            "info",
        )
        return redirect(url_for("reset_password"))
    return render_template("forgot_password.html")


@app.route("/find-id", methods=["GET", "POST"])
@limiter.limit("10/minute")
def find_id():
    """아이디 찾기 — 가입 이메일로 로그인 아이디 안내 메일 발송.

    이메일 존재 여부와 무관하게 동일 문구로 응답한다 (계정 열거 방지 —
    비밀번호 찾기와 동일 원칙). 발송 실패도 응답을
    바꾸지 않는다 (best-effort, 로그만).
    """
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        client = get_client_by_email(email) if is_valid_email(email) else None
        if client and client.get("active"):
            try:
                # 수신자는 입력값이 아닌 DB 의 가입 이메일 (동일 값이지만 원칙)
                send_find_id_email(
                    client.get("email") or email, client.get("username") or "")
            except Exception:
                # send_find_id_email 은 예외 미전파가 원칙이나, 방어적으로
                # 어떤 예외도 응답 문구를 바꾸지 않게 한다
                app.logger.exception("아이디 찾기 메일 발송 실패")
        flash(
            "입력하신 이메일이 가입되어 있다면 아이디 안내 메일이 발송됐습니다. "
            "메일함(스팸함 포함)을 확인해주세요.",
            "info",
        )
        return redirect(url_for("login"))
    return render_template("find_id.html")


@app.route("/reset-password", methods=["GET", "POST"])
@limiter.limit("10/minute", methods=["POST"])  # 3차 주의-2: 코드 브루트포스 방지
def reset_password():
    email = session.get("pending_reset_email", "")
    client_id = session.get("pending_reset_client_id")

    if request.method == "POST":
        code = request.form.get("code", "").strip().replace(" ", "")
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")

        if not CODE_RE.match(code):
            flash("인증번호는 6자리 숫자입니다.", "danger")
        elif not is_strong_password(password):
            flash("비밀번호는 영문+숫자+특수문자 포함 8자 이상이어야 합니다.", "danger")
        elif password != password_confirm:
            flash("비밀번호 확인이 일치하지 않습니다.", "danger")
        else:
            consumed = (
                consume_auth_token(code, TOKEN_TYPE_PASSWORD_RESET, client_id)
                if client_id else None
            )
            if not consumed:
                # 3차 주의-2: 누적 실패 시 코드 무효화 — 브루트포스 차단
                if client_id and register_auth_code_failure(
                        client_id, TOKEN_TYPE_PASSWORD_RESET):
                    flash("인증번호를 여러 번 잘못 입력해 무효화되었습니다. "
                          "재발송 버튼을 눌러 새 인증번호를 받아주세요.", "danger")
                else:
                    flash("인증번호가 올바르지 않거나 만료되었습니다. 재발송 버튼을 눌러 새 인증번호를 받아주세요.", "danger")
            else:
                update_client_password(consumed, password)
                client = get_client_by_id(consumed)
                if client and client.get("username"):
                    reset_login_attempts(client["username"])
                session.pop("pending_reset_client_id", None)
                session.pop("pending_reset_email", None)
                flash("비밀번호가 재설정되었습니다. 새 비밀번호로 로그인해주세요.", "success")
                return redirect(url_for("login"))

    return render_template("reset_password.html", email=email)


@app.route("/reset-password/resend", methods=["POST"])
@limiter.limit("10/minute")
def reset_password_resend():
    email = session.get("pending_reset_email", "")
    client_id = session.get("pending_reset_client_id")
    if client_id and email:
        client = get_client_by_id(client_id)
        if client and client.get("active"):
            code = create_auth_token(
                client_id, TOKEN_TYPE_PASSWORD_RESET, RESET_CODE_MINUTES
            )
            try:
                send_password_reset_email(email, client.get("username") or "", code)
            except EmailSendError as e:
                app.logger.error("비밀번호 재설정 메일 재발송 실패: %s", e)
    flash(
        "입력하신 이메일이 가입되어 있다면 새 인증번호가 발송됐습니다.",
        "info",
    )
    return redirect(url_for("reset_password"))


@app.route("/api/check-username")
@limiter.limit("30/minute")
def api_check_username():
    req = CheckUsernameRequest.model_validate(request.args.to_dict())
    username = req.username.strip()
    if not username:
        return api.success({"available": False, "reason": "empty"})
    if username == ADMIN_USER:
        return api.success({"available": False, "reason": "reserved"})
    return api.success({"available": not is_username_taken(username)})


def _safe_referrer(fallback_endpoint: str, **values) -> str:
    """referrer 기반 redirect 검증 (R-5) — 내부 경로만 허용, 아니면 fallback.

    referrer 는 브라우저 제어 값이므로 자사 호스트의 내부 경로일 때만 사용한다.
    외부 URL·프로토콜 상대 URL("//...")·없음 → url_for(fallback_endpoint).
    """
    from urllib.parse import urlparse

    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if (
            (not parsed.netloc or parsed.netloc == request.host)
            and parsed.path.startswith("/")
            and not parsed.path.startswith("//")
        ):
            return parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return url_for(fallback_endpoint, **values)


def _safe_next_url(raw: str | None) -> str | None:
    """로그인 후 리다이렉트용 `next` 파라미터 검증 — 오픈 리다이렉트 방지.

    허용: "/" 로 시작하는 내부 경로 (단, "//" 또는 "/\\" 로 시작하는
    프로토콜-상대 URL은 거부).
    """
    if not raw:
        return None
    if not raw.startswith("/"):
        return None
    if raw.startswith("//") or raw.startswith("/\\"):
        return None
    return raw


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5/minute", methods=["POST"])  # 5차 주의-10: IP 기준 (계정 잠금과 병행)
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        remaining = get_lockout_remaining(username)
        if remaining > 0:
            mins = (remaining + 59) // 60
            flash(
                f"로그인 시도 횟수를 초과했습니다. 약 {mins}분 후 다시 시도해주세요.",
                "danger",
            )
            return render_template("login.html")

        authed = False
        if username == ADMIN_USER and password == _current_admin_password():
            reset_login_attempts(username)
            session.permanent = True
            session["user"] = username
            session["role"] = "admin"
            session["login_at"] = datetime.now().isoformat()
            nxt = _safe_next_url(request.args.get("next")) or url_for("admin_home")
            return redirect(nxt)

        client = authenticate_client(username, password)
        if client:
            if not client.get("email_verified"):
                flash(
                    "이메일 인증이 완료되지 않았습니다. 인증번호 재발송을 눌러 6자리 코드를 받아 입력해주세요.",
                    "warning",
                )
                return render_template("login.html")
            if not client.get("active"):
                flash("비활성화된 계정입니다. 관리자에게 문의해주세요.", "danger")
                return render_template("login.html")
            authed = True
            reset_login_attempts(username)
            # 세션 생성은 공용 헬퍼 단일 경로 (login·verify_email 공유).
            _establish_client_session(client)
            nxt = _safe_next_url(request.args.get("next"))
            if nxt:
                return redirect(nxt)
            return redirect(url_for("client_home"))

        if not authed:
            fails = register_login_failure(username)
            remain = LOGIN_MAX_FAILS - fails
            if remain > 0:
                flash(
                    f"아이디 또는 비밀번호가 올바르지 않습니다. (남은 시도 {remain}회)",
                    "danger",
                )
            else:
                flash(
                    f"계정이 잠겼습니다. {LOGIN_LOCK_MINUTES}분 후 다시 시도하세요.",
                    "danger",
                )
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("로그아웃 되었습니다.", "info")
    return redirect(url_for("login"))


# ── 루트 라우팅 ─────────────────────────────────────────────────────────────


@app.route("/")
def index():
    role = session.get("role")
    if role == "admin":
        return redirect(url_for("admin_home"))
    if role == "client":
        return redirect(url_for("client_home"))
    return redirect(url_for("login"))


@app.route("/privacy")
def privacy():
    return render_template("privacy.html")


@app.route("/terms")
def terms():
    return render_template("terms.html")


# ── 조회 헬퍼 ───────────────────────────────────────────────────────────────


def _client_threats(conn, client_id: int | None, limit: int = 200):
    """특정 client_id(또는 None=미분류 포함 전체 admin 뷰) 위협과 권고사항을 함께 조회."""
    sql = """
        SELECT t.id, t.source, t.type, t.value, t.threat_score,
               t.created_at, t.client_id,
               t.action_status, t.action_note, t.action_updated_at,
               c.company_name,
               a.summary AS analysis_summary,
               a.recommendation AS analysis_recommendation
        FROM threats t
        LEFT JOIN clients c ON t.client_id = c.id
        LEFT JOIN analysis a ON a.threat_id = t.id
        WHERE 1=1
    """
    params: list = []
    if client_id is not None:
        sql += " AND t.client_id = ?"
        params.append(client_id)
    sql += " ORDER BY t.threat_score DESC, t.created_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()

    items = []
    for r in rows:
        d = dict(r)
        d["grade"] = grade_of(d["threat_score"])
        d["grade_label"] = grade_label(d["grade"])
        d["needs_action"] = needs_action(d["grade"])
        status = d.get("action_status") or "pending"
        if status not in ACTION_LABELS:  # legacy 'in_progress' → pending
            status = "pending"
        d["action_status"] = status
        d["action_label"] = ACTION_LABELS[status]
        d["analysis_recommendation"] = effective_recommendation(
            d.get("analysis_recommendation"), d.get("type")
        )
        items.append(d)
    return items


def _grade_counts(conn, client_id: int | None):
    if client_id is None:
        rows = conn.execute("SELECT threat_score FROM threats").fetchall()
    else:
        rows = conn.execute(
            "SELECT threat_score FROM threats WHERE client_id = ?", (client_id,)
        ).fetchall()
    counts = {k: 0 for k, *_ in GRADES}
    for r in rows:
        counts[grade_of(r["threat_score"])] += 1
    return counts


def _software_with_cves(client_id: int) -> list[dict]:
    """고객사 탐지 SW 목록 + 각 SW(product/version) 에 매칭된 CVE 목록을 묶어 반환.

    CVE 는 source='nvd', type='cve', client_id=cid, raw_data.matched_product/version 을
    가진 레코드에서 골라 붙인다. 대시보드의 '버전 → CVE → 조치' 섹션에 사용.
    """
    software = get_client_software(client_id)
    if not software:
        return []

    conn = db_conn()
    try:
        cve_rows = conn.execute(
            """
            SELECT t.id, t.value, t.threat_score, t.raw_data, t.action_status,
                   a.recommendation
            FROM threats t
            LEFT JOIN analysis a ON a.threat_id = t.id
            WHERE t.client_id = ?
              AND t.source = 'nvd'
              AND t.type = 'cve'
            ORDER BY t.threat_score DESC
            """,
            (client_id,),
        ).fetchall()
    finally:
        conn.close()

    # product+version → list[cve] 매핑
    cves_by_pv: dict[tuple[str, str], list[dict]] = {}
    for r in cve_rows:
        try:
            raw = json.loads(r["raw_data"] or "{}")
        except Exception:
            raw = {}
        product = (raw.get("matched_product") or "").lower().strip()
        version = (raw.get("matched_version") or "").lower().strip()
        if not product:
            continue
        key = (product, version)
        cves_by_pv.setdefault(key, []).append({
            "id": r["id"],
            "cve": r["value"],
            "score": r["threat_score"],
            "severity": raw.get("severity"),
            "description": raw.get("description"),
            "recommendation": r["recommendation"],
            "action_status": r["action_status"] or "pending",
        })

    for sw in software:
        p = (sw.get("product") or "").lower().strip()
        v = (sw.get("version") or "").lower().strip()
        # 1) product+version 정확 매칭 → 2) product 만 매칭 (버전 미상 CVE도 표시)
        matched = cves_by_pv.get((p, v)) or cves_by_pv.get((p, "")) or []
        # 5개까지만 노출 (대시보드 가독성)
        sw["cves"] = matched[:5]
        sw["cve_total"] = len(matched)
    return software


def _action_summary(conn, client_id: int | None):
    """조치 상태 집계. pending/completed는 전체 위협, total은 심각/경계만."""
    sql = """
        SELECT
          SUM(CASE WHEN COALESCE(action_status,'pending') = 'completed'
                   THEN 1 ELSE 0 END) AS completed,
          SUM(CASE WHEN COALESCE(action_status,'pending') != 'completed'
                   THEN 1 ELSE 0 END) AS pending,
          SUM(CASE WHEN threat_score >= ? THEN 1 ELSE 0 END) AS total
        FROM threats
        WHERE 1=1
    """
    params: list = [THREAT_SCORE_WARNING]
    if client_id is not None:
        sql += " AND client_id = ?"
        params.append(client_id)
    row = conn.execute(sql, params).fetchone()
    return {
        "pending": (row["pending"] if row else 0) or 0,
        "completed": (row["completed"] if row else 0) or 0,
        "total": (row["total"] if row else 0) or 0,
    }


# ── 관리자: 대시보드 (홈) ──────────────────────────────────────────────────


@app.route("/admin")
@admin_required
def admin_home():
    conn = db_conn()
    try:
        unassigned = conn.execute(
            "SELECT COUNT(*) FROM threats WHERE client_id IS NULL"
        ).fetchone()[0]
        client_rows = conn.execute(
            "SELECT id, company_name, domain, active FROM clients ORDER BY company_name"
        ).fetchall()
        stat_rows = conn.execute(
            """
            SELECT client_id,
                   SUM(CASE WHEN threat_score >= ? THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN threat_score >= ? AND threat_score < ? THEN 1 ELSE 0 END) AS warning,
                   SUM(CASE WHEN COALESCE(action_status,'pending') != 'completed'
                            THEN 1 ELSE 0 END) AS act_pending,
                   SUM(CASE WHEN COALESCE(action_status,'pending') = 'completed'
                            THEN 1 ELSE 0 END) AS act_completed
            FROM threats
            WHERE client_id IS NOT NULL
            GROUP BY client_id
            """,
            (
                THREAT_SCORE_CRITICAL,
                THREAT_SCORE_WARNING,
                THREAT_SCORE_CRITICAL,
            ),
        ).fetchall()
    finally:
        conn.close()

    stats = {r["client_id"]: dict(r) for r in stat_rows}
    client_cards = []
    for c in client_rows:
        s = stats.get(c["id"], {})
        client_cards.append({
            "id": c["id"],
            "company_name": c["company_name"],
            "domain": c["domain"],
            "active": c["active"],
            "critical": s.get("critical", 0) or 0,
            "warning": s.get("warning", 0) or 0,
            "act_pending": s.get("act_pending", 0) or 0,
            "act_completed": s.get("act_completed", 0) or 0,
        })

    return render_template(
        "admin_home.html",
        unassigned=unassigned,
        client_cards=client_cards,
    )


# ── 관리자: 고객사 관리 ─────────────────────────────────────────────────────


@app.route("/admin/change-password", methods=["GET", "POST"])
@admin_required
def admin_change_password():
    global ADMIN_PASSWORD
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        new_pw_confirm = request.form.get("new_password_confirm", "")

        if current != _current_admin_password():
            flash("현재 비밀번호가 올바르지 않습니다.", "danger")
        elif not is_strong_password(new_pw):
            flash("새 비밀번호는 영문+숫자+특수문자 포함 8자 이상이어야 합니다.", "danger")
        elif new_pw != new_pw_confirm:
            flash("새 비밀번호 확인이 일치하지 않습니다.", "danger")
        elif new_pw == current:
            flash("새 비밀번호는 현재 비밀번호와 달라야 합니다.", "danger")
        else:
            try:
                ENV_PATH.touch(exist_ok=True)
                set_key(str(ENV_PATH), "ADMIN_USER", ADMIN_USER, quote_mode="never")
                set_key(str(ENV_PATH), "ADMIN_PASSWORD", new_pw, quote_mode="never")
            except OSError as e:
                app.logger.error(".env 업데이트 실패: %s", e)
                flash(".env 파일 저장에 실패했습니다. 권한을 확인해주세요.", "danger")
                return render_template("admin_change_password.html")
            ADMIN_PASSWORD = new_pw
            os.environ["ADMIN_PASSWORD"] = new_pw
            flash("관리자 비밀번호가 변경되었습니다.", "success")
            return redirect(url_for("admin_home"))

    return render_template("admin_change_password.html")


@app.route("/admin/clients")
@admin_required
def admin_clients_list():
    clients = get_clients(active_only=False)
    conn = db_conn()
    try:
        rows = conn.execute(
            """
            SELECT client_id, COUNT(*) AS total,
                   SUM(CASE WHEN threat_score >= ? THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN threat_score >= ? AND threat_score < ? THEN 1 ELSE 0 END) AS warning,
                   SUM(CASE WHEN COALESCE(action_status,'pending') != 'completed'
                            THEN 1 ELSE 0 END) AS action_pending
            FROM threats
            GROUP BY client_id
            """,
            (
                THREAT_SCORE_CRITICAL,
                THREAT_SCORE_WARNING,
                THREAT_SCORE_CRITICAL,
            ),
        ).fetchall()
    finally:
        conn.close()
    stats = {r["client_id"]: dict(r) for r in rows}
    for c in clients:
        s = stats.get(c["id"], {})
        c["threat_total"] = s.get("total", 0)
        c["threat_critical"] = s.get("critical", 0) or 0
        c["threat_warning"] = s.get("warning", 0) or 0
        c["action_pending"] = s.get("action_pending", 0) or 0
    return render_template("admin_clients.html", clients=clients)


@app.route("/admin/clients/<int:client_id>/toggle", methods=["POST"])
@admin_required
def admin_clients_toggle(client_id):
    conn = db_conn()
    try:
        row = conn.execute(
            "SELECT active, company_name FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        flash("고객사를 찾을 수 없습니다.", "danger")
        return redirect(url_for("admin_clients_list"))
    new_active = 0 if row["active"] else 1
    update_client(client_id, active=new_active)
    flash(
        f"'{row['company_name']}' {'활성화' if new_active else '비활성화'} 완료",
        "info",
    )
    return redirect(_safe_referrer("admin_clients_list"))


# 관리자 화면에는 고객 삭제 기능이 없다 (오조작 방지). 계정 삭제 경로는
# 고객 본인의 자발적 탈퇴(delete_account, 비밀번호 재확인)뿐이다.
# 법적 요청 등 특수 상황은 운영자가 서버에서
# utils.db_manager.delete_client 를 스크립트로 호출해 처리한다.


# ── 관리자: 고객사 관리 (수정/활성화 전용, 신규 등록은 /register) ─────────────


@app.route("/clients/<int:client_id>/edit", methods=["GET", "POST"])
@admin_required
def clients_edit(client_id):
    conn = db_conn()
    try:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        flash("고객사를 찾을 수 없습니다.", "danger")
        return redirect(url_for("admin_clients_list"))
    client = dict(row)
    client["ip_list"] = json.loads(client.get("ip_list") or "[]")

    if request.method == "POST":
        company_name = request.form.get("company_name", "").strip()
        # W-12: domain/email_domain 은 scan_targets 자동 동기화 캐시 —
        # 이 폼에서 편집해도 고객이 도메인을 추가/삭제하는 순간 덮어써져
        # 무의미했다. 필드를 읽기 전용으로 바꾸고 여기서도 갱신하지 않는다
        # (변경 경로는 고객 설정의 도메인 카드 단일화).
        ip_raw = request.form.get("ip_list", "").strip()
        ip_list = [x.strip() for x in ip_raw.replace("\n", ",").split(",") if x.strip()]
        username = request.form.get("username", "").strip() or None
        password = request.form.get("password", "")
        active = 1 if request.form.get("active") == "on" else 0
        if not company_name:
            flash("고객사명은 필수입니다.", "danger")
        elif password and not is_strong_password(password):
            # N-e: 폼 placeholder("영문+숫자+특수문자 8자 이상")와 서버 검증 일치
            flash("비밀번호는 영문+숫자+특수문자 포함 8자 이상이어야 합니다.", "danger")
        else:
            try:
                update_client(
                    client_id,
                    company_name=company_name,
                    ip_list=ip_list,
                    username=username,
                    password=password,  # 빈 문자열이면 무시됨
                    active=active,
                )
            except sqlite3.IntegrityError:
                flash("이미 사용 중인 아이디입니다.", "danger")
                return render_template("client_form.html", client=client, action_label="수정")
            flash("수정 완료", "success")
            return redirect(url_for("admin_clients_list"))

    return render_template("client_form.html", client=client, action_label="수정")


# ── 관리자: 고객사 위협 대시보드 ────────────────────────────────────────────


@app.route("/clients/<int:client_id>")
@admin_required
def clients_detail(client_id):
    tab = request.args.get("tab", "all")
    if tab not in ACTION_LABELS:
        tab = "all"
    type_filter = request.args.get("type", "").strip()

    conn = db_conn()
    try:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
        if not row:
            flash("고객사를 찾을 수 없습니다.", "danger")
            return redirect(url_for("admin_clients_list"))
        client = dict(row)
        client["ip_list"] = json.loads(client.get("ip_list") or "[]")

        counts = _grade_counts(conn, client_id)
        action_summary = _action_summary(conn, client_id)

        sql = """
            SELECT t.id, t.source, t.type, t.value, t.threat_score,
                   t.created_at, t.client_id,
                   t.action_status, t.action_note, t.action_updated_at,
                   c.company_name,
                   a.summary AS analysis_summary,
                   a.recommendation AS analysis_recommendation
            FROM threats t
            LEFT JOIN clients c ON t.client_id = c.id
            LEFT JOIN analysis a ON a.threat_id = t.id
            WHERE t.client_id = ?
        """
        params: list = [client_id]
        if tab == "pending":
            sql += " AND COALESCE(t.action_status, 'pending') != 'completed'"
        elif tab == "completed":
            sql += " AND COALESCE(t.action_status, 'pending') = 'completed'"
        if type_filter:
            sql += " AND t.type = ?"
            params.append(type_filter)
        sql += " ORDER BY t.threat_score DESC, t.created_at DESC LIMIT 200"
        rows = conn.execute(sql, params).fetchall()

        type_rows = conn.execute(
            "SELECT DISTINCT type FROM threats "
            "WHERE client_id = ? AND type IS NOT NULL AND type != '' "
            "ORDER BY type",
            (client_id,),
        ).fetchall()
        threat_types = [r["type"] for r in type_rows]
    finally:
        conn.close()

    items = []
    for r in rows:
        d = dict(r)
        d["grade"] = grade_of(d["threat_score"])
        d["grade_label"] = grade_label(d["grade"])
        d["needs_action"] = needs_action(d["grade"])
        status = d.get("action_status") or "pending"
        if status not in ACTION_LABELS:
            status = "pending"
        d["action_status"] = status
        d["action_label"] = ACTION_LABELS[status]
        d["analysis_recommendation"] = effective_recommendation(
            d.get("analysis_recommendation"), d.get("type")
        )
        items.append(d)

    software = _software_with_cves(client_id)

    return render_template(
        "client_detail.html",
        client=client,
        threats=items,
        grade_counts=counts,
        action_summary=action_summary,
        grades=GRADES,
        threat_types=threat_types,
        current_tab=tab,
        current_type=type_filter,
        software=software,
    )


# ── 조치 업데이트 (admin + client 공용) ─────────────────────────────────────


@app.route("/threats/<int:threat_id>/action", methods=["POST"])
@login_required
def threats_action(threat_id):
    # admin 은 조치 읽기 전용 — 쓰기 차단 (고객사 자체 입력만 유효).
    if session.get("role") != "client":
        abort(403)

    status = request.form.get("action_status", "pending").strip()
    note = request.form.get("action_note", "").strip() or None
    if status not in ACTION_LABELS:
        flash("잘못된 조치 상태입니다.", "danger")
        return redirect(_safe_referrer("index"))
    if status == "completed" and not note:
        flash("조치완료 처리에는 메모가 반드시 필요합니다.", "danger")
        return redirect(_safe_referrer("index"))

    conn = db_conn()
    try:
        row = conn.execute(
            "SELECT client_id, threat_score FROM threats WHERE id = ?", (threat_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        abort(404)

    # 자기 회사 위협만 수정 가능
    if row["client_id"] != session.get("client_id"):
        abort(403)

    update_threat_action(threat_id, status, note)
    flash("조치 정보가 저장되었습니다.", "success")
    return redirect(url_for("client_home") + f"#threat-{threat_id}")


# ── 고객사 포털 ─────────────────────────────────────────────────────────────


@app.route("/my")
@active_account_required
def client_home():
    client_id = session.get("client_id")
    tab = request.args.get("tab", "pending")
    if tab not in ACTION_LABELS:
        tab = "pending"
    type_filter = request.args.get("type", "").strip()

    conn = db_conn()
    try:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
        if not row:
            session.clear()
            flash("계정 정보를 찾을 수 없습니다. 다시 로그인해주세요.", "danger")
            return redirect(url_for("login"))
        client = dict(row)
        client["ip_list"] = json.loads(client.get("ip_list") or "[]")

        counts = _grade_counts(conn, client_id)
        action_summary = _action_summary(conn, client_id)

        sql = """
            SELECT t.id, t.source, t.type, t.value, t.threat_score,
                   t.created_at, t.client_id, t.raw_data,
                   t.action_status, t.action_note, t.action_updated_at,
                   a.summary AS analysis_summary,
                   a.recommendation AS analysis_recommendation
            FROM threats t
            LEFT JOIN analysis a ON a.threat_id = t.id
            WHERE t.client_id = ?
        """
        params: list = [client_id]
        if tab == "pending":
            sql += " AND COALESCE(t.action_status, 'pending') != 'completed'"
        elif tab == "completed":
            sql += " AND COALESCE(t.action_status, 'pending') = 'completed'"
        if type_filter:
            sql += " AND t.type = ?"
            params.append(type_filter)
        sql += " ORDER BY t.threat_score DESC, t.created_at DESC LIMIT 200"
        rows = conn.execute(sql, params).fetchall()

        type_rows = conn.execute(
            "SELECT DISTINCT type FROM threats "
            "WHERE client_id = ? AND type IS NOT NULL AND type != '' "
            "ORDER BY type",
            (client_id,),
        ).fetchall()
        threat_types = [r["type"] for r in type_rows]
    finally:
        conn.close()

    items = []
    for r in rows:
        d = dict(r)
        d["grade"] = grade_of(d["threat_score"])
        d["grade_label"] = grade_label(d["grade"])
        d["needs_action"] = needs_action(d["grade"])
        status = d.get("action_status") or "pending"
        if status not in ACTION_LABELS:  # legacy 'in_progress' → pending
            status = "pending"
        d["action_status"] = status
        d["action_label"] = ACTION_LABELS[status]
        d["analysis_recommendation"] = effective_recommendation(
            d.get("analysis_recommendation"), d.get("type")
        )
        d["breach_info"] = _extract_hibp_breach_info(d.get("type"), d.get("raw_data"))
        d["evidence"] = build_threat_evidence(d)
        items.append(d)

    software = _software_with_cves(client_id)
    now = datetime.now()

    return render_template(
        "client_home.html",
        client=client,
        grade_counts=counts,
        action_summary=action_summary,
        threats=items,
        threat_types=threat_types,
        current_tab=tab,
        current_type=type_filter,
        software=software,
        now_year=now.year,
        now_month=now.month,
    )


def _next_scan_time_kst() -> datetime:
    """다음 자동 스캔 시각 (KST 08:00 / 13:00) 계산.

    scheduler.py 의 scheduled_scan_run 트리거 시각과 일치해야 함.
    현재 시각 이후의 가장 가까운 슬롯 반환. KST tz-aware datetime.
    """
    from zoneinfo import ZoneInfo
    kst = ZoneInfo("Asia/Seoul")
    now_kst = datetime.now(kst)
    candidates = [
        now_kst.replace(hour=8, minute=0, second=0, microsecond=0),
        now_kst.replace(hour=13, minute=0, second=0, microsecond=0),
        now_kst.replace(hour=8, minute=0, second=0, microsecond=0) + timedelta(days=1),
    ]
    for c in candidates:
        if c > now_kst:
            return c
    return candidates[-1]


def _kisa_to_grade_key(level: int | None) -> str:
    """KISA 1~5 → GRADES key (critical/warning/caution/interest/normal).

    배지 색상을 기존 대시보드 5단계 카드 스타일과 통일하기 위한 매핑.
    None / 범위 밖 → 'normal'.
    """
    return {
        5: "critical",
        4: "warning",
        3: "caution",
        2: "interest",
        1: "normal",
    }.get(level, "normal")


# 엔드포인트 분류별 표시 우선순위 — 낮을수록 먼저. 'safe'/'error'/None 은 뒤로.
_ENDPOINT_CLASS_RANK: dict[str, int] = {"exposed": 0, "protected": 1}
_ENDPOINT_CLASS_RANK_DEFAULT = 2


# 3xx 목적지 표시 최대 길이 — 표 셀 폭 한계. 앞쪽(스킴+호스트)을 남긴다.
_REDIRECT_DISPLAY_MAX = 80


def _format_redirect_display(redirect_to: str | None) -> str | None:
    """3xx Location → 화면 표시 문자열. 값이 없으면 None.

    호스트가 같아도 축약하지 않는다 — 80→443 HTTPS 전환이 가장 흔한 3xx 인데
    경로만 남기면 "→ /admin" 이 되어 전환 사실이 사라지고, 외부 도메인으로
    나가는 오픈 리다이렉트도 함께 가려지기 때문이다. 상대 경로("/login")는
    원래 짧으므로 그대로 두면 된다.

    스캔 대상 서버가 준 임의 문자열이므로 제어문자를 제거한다. HTML 이스케이프는
    Jinja2 자동 이스케이프가 담당하며, 링크(<a>)로 만들지 않는다 — 클릭 유도
    위험이 있어 텍스트로만 노출한다.
    """
    if not redirect_to:
        return None
    cleaned = "".join(ch for ch in str(redirect_to) if ch.isprintable()).strip()
    if not cleaned:
        return None
    if len(cleaned) > _REDIRECT_DISPLAY_MAX:
        return cleaned[:_REDIRECT_DISPLAY_MAX - 1] + "…"
    return cleaned


def _endpoint_sort_key(ep: dict) -> tuple:
    """엔드포인트 정렬 키 — 위험 등급 높은 순, 같은 등급 내에서는 노출 > 보호 > 그 외.

    화면 기본 표시분에 실제 위험 항목이 항상 포함되도록 하는 것이 목적.
    1순위를 risk_kisa 로 두는 이유: classification 을 앞에 두면 노출된 meta
    (/robots.txt, cvss 0.0 → 등급 1 정상) 가 보호된 admin (cvss 2.0 → 등급 2
    관심) 보다 위로 올라와, 조치 문의 우선순위를 등급 배지로 판단하려는
    사용자에게 정상 항목이 먼저 보인다.
    동순위는 port, path 로 안정 정렬 (기존 DB 정렬 순서 유지).
    """
    rank = _ENDPOINT_CLASS_RANK.get(ep.get("classification"),
                                    _ENDPOINT_CLASS_RANK_DEFAULT)
    cvss = ep.get("cvss_score") or 0.0
    kisa = ep.get("risk_kisa") or 0
    return (-kisa, -cvss, rank, ep.get("port") or 0, ep.get("path") or "")


def _build_server_card(target: dict) -> dict:
    """단일 도메인 카드 데이터 조립.

    target: {id, target, target_type}
    반환 dict keys:
      target, target_type, target_id,
      resolved_ips      — 페이지 렌더링 시점 A 레코드 (스캔 시점과 다를 수 있음)
      last_scan_at      — finished_at (str) 또는 None
      scan_status       — 'no_scan'|'no_results'|'ok'
      open_ports        — list[dict] (port + service + product + version + vulns)
      tls_records       — list[dict]
      endpoints         — list[dict]
      port_count, cve_count, tls_issue_count
      kisa_level        — 1~5
      grade_key         — critical/warning/caution/interest/normal
      ai_analysis       — Claude AI 분석 결과 dict 또는 None (KISA 4+ 스캔만 존재).
                          immediate_actions / midterm_actions 전체 리스트 포함.
    """
    card = {
        "target": target["target"],
        "target_type": target["target_type"],
        "target_id": target["id"],
        "resolved_ips": resolve_a_records(target["target"]),
        "last_scan_at": None,
        "scan_status": "no_scan",
        "open_ports": [],
        "tls_records": [],
        "endpoints": [],
        "port_count": 0,
        "cve_count": 0,
        "tls_issue_count": 0,
        "kisa_level": 1,
        "grade_key": "normal",
        "ai_analysis": None,
    }

    last_scan = get_latest_done_scan_for_target(target["id"])
    if not last_scan:
        return card  # no_scan

    card["last_scan_at"] = last_scan["finished_at"]

    # AI 조치 방안 — KISA 4+ 스캔에만 존재. 조회 실패해도 카드 렌더링은 계속 (best-effort).
    try:
        card["ai_analysis"] = get_scan_analysis(last_scan["id"])
    except Exception:
        logger.exception("[scan_id=%s] AI 분석 조회 실패 — 조치 방안 섹션 생략",
                         last_scan["id"])

    detail = get_scan_full_detail(last_scan["id"])
    if not detail:
        card["scan_status"] = "no_results"
        return card

    # 포트 + CVE 조합 — scan_result_id 별 vuln 묶기
    vulns_by_result: dict[int, list[dict]] = {}
    for v in detail["vulnerabilities"]:
        vulns_by_result.setdefault(v["scan_result_id"], []).append(v)

    open_ports = []
    for r in detail["results"]:
        if r["state"] != "open":
            continue
        port_vulns = vulns_by_result.get(r["id"], [])
        port_vulns.sort(key=lambda x: x.get("cvss_score") or 0, reverse=True)
        open_ports.append({
            "port": r["port"],
            "protocol": r["protocol"],
            "service": r.get("service") or "",
            "product": r.get("product") or "",
            "version": r.get("version") or "",
            "vulnerabilities": port_vulns,
        })
    open_ports.sort(key=lambda x: x["port"])
    card["open_ports"] = open_ports
    card["port_count"] = len(open_ports)
    card["cve_count"] = sum(len(p["vulnerabilities"]) for p in open_ports)

    # TLS 이슈 카운트 — 자체서명 / 도메인 불일치 / 약한 cipher / 30일 이내 만료 / error
    tls_records = detail["tls"]
    card["tls_records"] = tls_records
    tls_issues = 0
    for t in tls_records:
        if t.get("error"):
            tls_issues += 1
            continue
        if t.get("is_self_signed") == 1:
            tls_issues += 1
            continue
        if t.get("domain_match") == 0:
            tls_issues += 1
            continue
        if t.get("weak_cipher") == 1:
            tls_issues += 1
            continue
        days = t.get("days_until_expiry")
        if days is not None and days <= 30:
            tls_issues += 1
    card["tls_issue_count"] = tls_issues

    # 엔드포인트 — 위험한 것부터. 기본 표시분(상위 30건)에 노출/보호 엔드포인트가
    # 반드시 들어가도록 정렬한다. DB 기본 정렬(port, path)로는 safe 항목이 앞을
    # 차지해 실제 위험 항목이 "외 N개"에 묻히는 문제가 있었다.
    card["endpoints"] = sorted(detail["endpoints"], key=_endpoint_sort_key)
    # 3xx 는 "보호" 단정 대신 목적지를 함께 보여준다 (템플릿이 이 값을 씀).
    for ep in card["endpoints"]:
        ep["redirect_display"] = _format_redirect_display(ep.get("redirect_to"))

    # 종합 등급 — scan_summary 우선, 없으면 results/endpoints 기반 max
    summary = detail.get("summary") or {}
    level = summary.get("kisa_level") or 1
    for ep in detail["endpoints"]:
        ep_kisa = ep.get("risk_kisa")
        if ep_kisa and ep_kisa > level:
            level = ep_kisa
    card["kisa_level"] = level
    card["grade_key"] = _kisa_to_grade_key(level)

    card["scan_status"] = "ok" if (open_ports or tls_records or detail["endpoints"]) else "no_results"
    return card


@app.route("/my/server-vulnerabilities")
@active_account_required
def server_vulnerabilities():
    """능동 스캔 결과를 도메인별 카드로 표시.

    옵션 A 확정: scan_targets.target 기준 1 카드, 한 도메인 여러 IP 합산.
    DB 스키마 변경 없음. http_probes(보안 헤더) 섹션은 이번 MVP 제외.
    """
    client_id = session.get("client_id")
    selected_domain = request.args.get("domain", "").strip()

    targets = get_authorized_targets_by_customer(client_id)
    if selected_domain:
        visible = [t for t in targets if t["target"] == selected_domain]
    else:
        visible = targets

    cards = [_build_server_card(t) for t in visible]

    # 상단 요약 카드
    summary = {
        "domain_count": len([c for c in cards if c["scan_status"] == "ok"]),
        "port_total": sum(c["port_count"] for c in cards),
        "cve_total": sum(c["cve_count"] for c in cards),
        "tls_issue_total": sum(c["tls_issue_count"] for c in cards),
    }

    last_scan_at = max(
        (c["last_scan_at"] for c in cards if c["last_scan_at"]),
        default=None,
    )

    next_scan = _next_scan_time_kst()
    next_scan_label = next_scan.strftime("%m/%d %H:%M")

    return render_template(
        "server_vulnerabilities.html",
        cards=cards,
        all_targets=targets,
        selected_domain=selected_domain,
        summary=summary,
        last_scan_at=last_scan_at,
        next_scan_label=next_scan_label,
        has_targets=len(targets) > 0,
    )


# (2026-08-21) /my/report/monthly 레거시 리다이렉트 라우트 삭제 — 어떤
# 화면에서도 링크되지 않는 고아 라우트 (월간 보고서는 /siem 의 PDF 다운로드).


@app.route("/my/settings", methods=["GET", "POST"])
@client_required
def client_settings():
    client_id = session["client_id"]
    conn = db_conn()
    try:
        row = conn.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
    finally:
        conn.close()
    if not row:
        session.clear()
        flash("계정 정보를 찾을 수 없습니다. 다시 로그인해주세요.", "danger")
        return redirect(url_for("login"))
    client = dict(row)
    client["ip_list"] = json.loads(client.get("ip_list") or "[]")

    if request.method == "POST":
        company_name = request.form.get("company_name", "").strip()
        ip_list = _collect_list("ip_list")
        password = request.form.get("password", "")
        password_confirm = request.form.get("password_confirm", "")
        telegram_token = request.form.get("telegram_token", "").strip() or None
        telegram_chat_id = request.form.get("telegram_chat_id", "").strip() or None

        # 도메인은 카드 UI 가 /my/settings/domains* fetch 로 별도 관리.
        # POST 폼은 회사명/IP/비밀번호/텔레그램만 처리.

        invalid_ip = next((ip for ip in ip_list if not is_valid_ipv4(ip)), None)

        if not company_name:
            flash("고객사명은 필수입니다.", "danger")
        elif not ip_list:
            flash("모니터링 대상 IP를 최소 1개 이상 입력해주세요.", "danger")
        elif invalid_ip:
            flash(f"올바른 IPv4 주소 형식이 아닙니다: {invalid_ip}", "danger")
        elif password and not is_strong_password(password):
            flash("비밀번호는 영문+숫자+특수문자 포함 8자 이상이어야 합니다.", "danger")
        elif password and password != password_confirm:
            flash("비밀번호 확인이 일치하지 않습니다.", "danger")
        elif telegram_chat_id and not re.fullmatch(r"-?\d+", telegram_chat_id):
            flash("텔레그램 채팅 ID는 숫자여야 합니다.", "danger")
        elif bool(telegram_token) != bool(telegram_chat_id):
            flash("텔레그램 봇 토큰과 채팅 ID는 함께 입력해야 합니다.", "danger")
        else:
            update_client(
                client_id,
                company_name=company_name,
                ip_list=ip_list,
                password=password,  # 빈 문자열은 무시됨
                telegram_token=telegram_token,
                telegram_chat_id=telegram_chat_id,
            )
            session["company_name"] = company_name
            flash("정보가 저장되었습니다.", "success")
            return redirect(url_for("client_settings"))

    # 도메인 카드 — scan_targets 가 source of truth.
    # record_name/value 사전 계산해 템플릿이 DNS prefix 상수에 의존하지 않도록 한다.
    conn = db_conn()
    try:
        domain_rows = conn.execute(
            "SELECT id, target, authorized, authorized_at, status, "
            "verification_token "
            "FROM scan_targets WHERE customer_id = ? AND target_type = 'domain' "
            "ORDER BY id",
            (client_id,),
        ).fetchall()
    finally:
        conn.close()
    client["scan_targets"] = [
        {
            **dict(r),
            "record_name": verification_record_name(r["target"]),
            "record_value": verification_record_value(r["verification_token"] or ""),
        }
        for r in domain_rows
    ]

    software = _software_with_cves(client_id)

    # CTI 라벨은 실제 감시 게이트(monitoring_enabled)와 동일 판정.
    from utils.db_manager import monitoring_enabled as _monitoring_enabled
    return render_template(
        "client_settings.html",
        client=client,
        software=software,
        cti_monitoring=_monitoring_enabled(client),
    )


@app.route("/my/settings/notification-email", methods=["POST"])
@limiter.limit("30/minute")
@client_required
def save_notification_email():
    """POST /my/settings/notification-email — 알림 수신 이메일 저장.

    body (form): notification_email=<str> + csrf_token
    - 빈 값이면 NULL 저장 → 발송 시 가입 이메일(clients.email)로 fallback.
    - 비어있지 않으면 이메일 형식 검증 후 저장.

    텔레그램 설정과 독립적이며, 기존 /my/settings 폼·update_client 는 건드리지 않는다.
    """
    client_id = session["client_id"]
    raw = request.form.get("notification_email", "").strip()

    if raw and not is_valid_email(raw):
        flash("올바른 이메일 형식이 아닙니다.", "danger")
        return redirect(url_for("client_settings"))

    value = raw or None  # 빈 값은 NULL 저장 → 가입 이메일로 fallback
    conn = db_conn()
    try:
        with conn:
            conn.execute(
                "UPDATE clients SET notification_email = ? WHERE id = ?",
                (value, client_id),
            )
    finally:
        conn.close()

    if value:
        flash("알림 수신 이메일이 저장되었습니다.", "success")
    else:
        flash("알림 수신 이메일을 비웠습니다. 알림은 가입 이메일로 발송됩니다.", "success")
    return redirect(url_for("client_settings"))


# ── 도메인 통합 UI — session-based wrapper 라우트 (3개) ──────────────────────


def _sync_email_domain_from_scan_targets(conn, customer_id: int) -> None:
    """scan_targets(target_type='domain') 를 클라이언트 도메인 캐시(email_domain + domain) 에 동기.

    같은 트랜잭션(conn) 안에서 INSERT/DELETE 직후 호출. 도메인 0개면 두 컬럼 모두 NULL.
    HIBP/VirusTotal/OpenPhish 매칭부가 두 컬럼을 읽으므로 둘 다 갱신해야 삭제된
    도메인의 phishing 매칭 잔존(false positive) 을 막을 수 있다.
    """
    rows = conn.execute(
        "SELECT target FROM scan_targets "
        "WHERE customer_id = ? AND target_type = 'domain' ORDER BY id",
        (customer_id,),
    ).fetchall()
    domains = [r[0] for r in rows]
    email_domain_value = ",".join(domains) if domains else None
    domain_value = domains[0] if domains else None
    conn.execute(
        "UPDATE clients SET email_domain = ?, domain = ? WHERE id = ?",
        (email_domain_value, domain_value, customer_id),
    )


@app.route("/my/settings/domains", methods=["POST"])
@limiter.limit("30/minute")
@client_required
def settings_domain_add():
    """POST /my/settings/domains — 도메인 1개 추가 + scan_targets pending 등록.

    body (form): domain=<str> + csrf_token
    응답: api.success({target_id, target, status, verification})
    """
    customer_id = session["client_id"]
    raw = request.form.get("domain", "")
    normalized = split_domains(raw)
    if len(normalized) != 1:
        return api.error(
            "INVALID_DOMAIN",
            "도메인 1개를 정확히 입력해주세요.",
            status=400,
        )
    domain = normalized[0]
    if not is_valid_domain(domain):
        return api.error(
            "INVALID_DOMAIN",
            "올바른 도메인 형식이 아닙니다. (예: example.com)",
            status=400,
        )

    token = secrets.token_urlsafe(32)
    try:
        # 3차 심각-2: raw connect → db_conn() (FK ON + busy_timeout 30s)
        conn = db_conn()
        try:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO scan_targets
                        (customer_id, target, target_type, authorized,
                         verification_token, verification_method, status)
                    VALUES (?, ?, 'domain', 0, ?, 'dns_txt', 'pending')
                    """,
                    (customer_id, domain, token),
                )
                target_id = cur.lastrowid
                _sync_email_domain_from_scan_targets(conn, customer_id)
        finally:
            conn.close()
    except sqlite3.IntegrityError:
        return api.error(
            "TARGET_ALREADY_REGISTERED",
            "이미 등록된 도메인입니다.",
            status=409,
            detail={"target": domain},
        )

    record_name = verification_record_name(domain)
    record_value = verification_record_value(token)
    return api.success({
        "target_id": target_id,
        "target": domain,
        "customer_id": customer_id,
        "status": "pending",
        "verification": {
            "method": "dns_txt",
            "record_name": record_name,
            "record_type": "TXT",
            "record_value": record_value,
            "instructions": (
                f"도메인 DNS 관리자에게 다음 TXT 레코드 추가를 요청하세요:\n"
                f"  Name:  {record_name}\n"
                f"  Type:  TXT\n"
                f"  Value: {record_value}\n"
                f"DNS 전파 (TTL 만큼 대기) 후 "
                f"POST /my/settings/domains/{target_id}/verify 호출."
            ),
        },
    })


@app.route("/my/settings/domains/<int:target_id>/verify", methods=["POST"])
@limiter.limit("5/minute")
@client_required
def settings_domain_verify(target_id: int):
    """POST /my/settings/domains/<id>/verify — DNS TXT 검증 (session)."""
    customer_id = session["client_id"]
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("도메인이 존재하지 않습니다.", code="TARGET_NOT_FOUND")
    if target["customer_id"] != customer_id:
        abort(403)
    authorized_by = f"session:client:{customer_id}"
    return _verify_response(_perform_dns_verification(target, authorized_by))


@app.route("/my/settings/domains/<int:target_id>/status", methods=["GET"])
@limiter.limit("60/minute")
@client_required
def settings_domain_status(target_id: int):
    """GET /my/settings/domains/<id>/status — 프론트 폴링용 인증 상태 조회.

    백그라운드 워커가 비동기로 status 를 갱신하므로 프론트는 본 라우트만 폴링.
    DNS 조회 없음 (DB SELECT only). 응답: {status, authorized}.
    """
    customer_id = session["client_id"]
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("도메인이 존재하지 않습니다.", code="TARGET_NOT_FOUND")
    if target["customer_id"] != customer_id:
        abort(403)
    return api.success({
        "status": target["status"],
        "authorized": bool(target["authorized"]),
    })


@app.route("/my/settings/domains/<int:target_id>", methods=["DELETE"])
@limiter.limit("10/minute")
@client_required
def settings_domain_delete(target_id: int):
    """DELETE /my/settings/domains/<id> — scan_targets DELETE + email_domain 동기 갱신."""
    customer_id = session["client_id"]
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("도메인이 존재하지 않습니다.", code="TARGET_NOT_FOUND")
    if target["customer_id"] != customer_id:
        abort(403)

    running = count_running_scans_for_target(target_id)
    if running > 0:
        raise ConflictError(
            "진행 중인 스캔이 있어 도메인을 제거할 수 없습니다.",
            code="SCAN_IN_PROGRESS",
            detail={"running_scans": running},
        )

    # 3차 심각-2: raw connect(FK OFF)가 CASCADE 를 무시해 scans/events 고아를
    # 남기던 경로 — db_conn()(FK ON + busy_timeout)으로 교체. JWT 삭제 경로
    # (api_target_delete → db_manager)와 동작 일치.
    conn = db_conn()
    try:
        with conn:
            conn.execute("DELETE FROM scan_targets WHERE id = ?", (target_id,))
            _sync_email_domain_from_scan_targets(conn, customer_id)
    finally:
        conn.close()

    return api.success({"deleted": True, "target_id": target_id})


# ── SIEM API (SIEM-3) ───────────────────────────────────────────────────────

@app.route("/siem")
@login_required
def siem_page():
    """SIEM 검색 + 타임라인 페이지 (SSR).

    admin: 활성 client 목록을 dropdown 으로. 본인 데이터 없음.
    client: 자기 client_id 강제 (hidden), dropdown 숨김.
    """
    is_admin = session.get("role") == "admin"
    if is_admin:
        # admin: 비활성 client 도 dropdown 노출 — events 는 active 무관 검색 대상.
        # "기업 관리" 페이지(active_only=False) 와 표시 일관성.
        clients = get_clients(active_only=False)
        client_options = [
            {"id": c["id"], "name": c.get("company_name") or f"client #{c['id']}"}
            for c in clients
        ]
        client_id = None
    else:
        client_options = []
        client_id = session.get("client_id")
    from utils.kisa import KISA_LABELS
    return render_template(
        "siem.html",
        is_admin=is_admin,
        client_options=client_options,
        client_id=client_id,
        # 3차 참고-7: JS 라벨 사본 제거 — utils.kisa 단일 소스 서버 주입
        kisa_labels=KISA_LABELS,
    )


@app.route("/api/siem/search")
@limiter.limit("60/minute")
@siem_auth_required
def api_siem_search():
    """GET /api/siem/search — events 검색 (D15: offset 기반, max=200).

    인증: Bearer JWT 또는 Flask 세션 (siem_auth_required).
    """
    req = SiemSearchRequest.model_validate(request.args.to_dict())
    role = g.siem_role
    if role == "admin":
        if req.client_id is None:
            raise ValidationError("client_id 가 필요합니다.",
                                  code="MISSING_CLIENT_ID")
        client_id = req.client_id
    else:
        client_id = g.siem_client_id
        if client_id is None:
            raise UnauthorizedError("client_id 정보가 없습니다.")

    result = search_events(
        client_id=client_id,
        threat_type=req.threat_type,
        min_kisa=req.min_kisa,
        date_from=req.date_from,
        date_to=req.date_to,
        q=req.q,
        limit=req.limit,
        offset=req.offset,
    )
    return api.success(result)


@app.route("/api/siem/report")
@limiter.limit("10/minute")
@siem_auth_required
def api_siem_report():
    """GET /api/siem/report?year=&month=&client_id= — 월간 보안 보고서 PDF.

    매번 즉시 생성 (2026-05-16): 디스크 캐싱 제거. 코드 변경 / 데이터 누적이
    바로 PDF 에 반영되도록.
    인증: Bearer JWT 또는 Flask 세션 (siem_auth_required).
    권한: admin 은 query client_id 사용, client 는 자기 client_id 강제.
    """
    try:
        year = int(request.args.get("year", "").strip())
        month = int(request.args.get("month", "").strip())
    except (ValueError, AttributeError):
        raise ValidationError("year/month 가 필요합니다.",
                                code="MISSING_PERIOD")
    if not (1 <= month <= 12) or year < 2024 or year > 2100:
        raise ValidationError("잘못된 year/month 입니다.",
                                code="INVALID_PERIOD")

    role = g.siem_role
    if role == "admin":
        try:
            client_id = int(request.args.get("client_id", "").strip())
        except (ValueError, AttributeError):
            raise ValidationError("client_id 가 필요합니다.",
                                    code="MISSING_CLIENT_ID")
    else:
        client_id = g.siem_client_id
        if client_id is None:
            raise UnauthorizedError("client_id 정보가 없습니다.")

    from utils.compliance_pdf import build_compliance_pdf
    try:
        buf = build_compliance_pdf(client_id, year, month)
    except ImportError:
        raise CustomException(
            "PDF 생성 모듈(reportlab)이 설치되지 않았습니다.",
            code="PDF_LIB_MISSING", status=500,
        )

    return send_file(
        buf,
        as_attachment=True,
        download_name=f"보안보고서-{year}-{month:02d}.pdf",
        mimetype="application/pdf",
    )


@app.route("/api/siem/timeline")
@limiter.limit("60/minute")
@siem_auth_required
def api_siem_timeline():
    """GET /api/siem/timeline — 일별 집계 (D16: 기본 30일).

    인증: Bearer JWT 또는 Flask 세션 (siem_auth_required).
    """
    req = SiemTimelineRequest.model_validate(request.args.to_dict())
    role = g.siem_role
    if role == "admin":
        if req.client_id is None:
            raise ValidationError("client_id 가 필요합니다.",
                                  code="MISSING_CLIENT_ID")
        client_id = req.client_id
    else:
        client_id = g.siem_client_id
        if client_id is None:
            raise UnauthorizedError("client_id 정보가 없습니다.")

    series = get_timeline_events(
        client_id, days=req.days,
        threat_type=req.threat_type, min_kisa=req.min_kisa,
        date_from=req.date_from, date_to=req.date_to, q=req.q,
    )
    return api.success({
        "labels": [s["date"] for s in series],
        "series": series,
    })


# ── 인증 API (6-5a) ─────────────────────────────────────────────────────────


def _build_token_pair(identity: str, role: str, client_id: int | None) -> dict:
    """access + refresh 쌍 발급 + refresh DB 등록. 응답 dict 반환."""
    claims = {"role": role, "client_id": client_id}
    access = create_access_token(identity=identity, additional_claims=claims)
    refresh = create_refresh_token(identity=identity, additional_claims=claims)
    decoded = decode_token(refresh)
    insert_refresh_token(
        jti=decoded["jti"],
        user_id=identity,
        role=role,
        expires_at=datetime.fromtimestamp(decoded["exp"]),
    )
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": JWT_ACCESS_EXPIRES_MIN * 60,
    }


@app.route("/api/auth/login", methods=["POST"])
@limiter.limit("5/minute")
def api_auth_login():
    """POST /api/auth/login — body: {"username", "password"}.

    admin (환경변수) 또는 client (DB) 인증. login_attempts 잠금 검사 포함.
    """
    req = AuthLoginRequest.model_validate(request.get_json(silent=True) or {})

    remaining = get_lockout_remaining(req.username)
    if remaining > 0:
        raise ConflictError(
            "로그인 시도 횟수를 초과했습니다. 잠시 후 다시 시도해주세요.",
            code="ACCOUNT_LOCKED",
            status=423,
            detail={"retry_after_seconds": remaining},
        )

    if req.username == ADMIN_USER and req.password == _current_admin_password():
        reset_login_attempts(req.username)
        tokens = _build_token_pair(identity=ADMIN_USER, role="admin", client_id=None)
        return api.success(tokens)

    client = authenticate_client(req.username, req.password)
    if client and client.get("active") and client.get("email_verified"):
        # login 조건(active·email_verified)과 동일 기준으로 토큰 발급.
        reset_login_attempts(req.username)
        tokens = _build_token_pair(
            identity=str(client["id"]),
            role="client",
            client_id=client["id"],
        )
        return api.success(tokens)

    register_login_failure(req.username)
    raise UnauthorizedError(
        "사용자명 또는 비밀번호가 올바르지 않습니다.",
        code="INVALID_CREDENTIALS",
    )


@app.route("/api/auth/refresh", methods=["POST"])
@limiter.limit("30/minute")
@jwt_required(refresh=True)
def api_auth_refresh():
    """POST /api/auth/refresh — refresh token (Authorization: Bearer ...) 으로 새 access token 발급."""
    identity = get_jwt_identity()
    claims = get_jwt()
    # 발급 시점 게이트가 갱신으로 우회되지 않도록 동일 검사
    # (발급 후 계정이 비활성화·삭제된 경우 차단).
    if claims.get("role") == "client":
        client = get_client_by_id(claims.get("client_id"))
        if not _client_access_allowed(client):
            raise ForbiddenError(
                "비활성화되었거나 종료된 계정입니다. 관리자에게 문의해주세요.",
                code="ACCOUNT_INACTIVE",
            )
    new_claims = {"role": claims.get("role"), "client_id": claims.get("client_id")}
    access = create_access_token(identity=identity, additional_claims=new_claims)
    return api.success({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": JWT_ACCESS_EXPIRES_MIN * 60,
    })


@app.route("/api/auth/logout", methods=["POST"])
@limiter.limit("60/minute")
@jwt_required(refresh=True)
def api_auth_logout():
    """POST /api/auth/logout — refresh token 으로 호출, 해당 jti revoke."""
    jti = get_jwt()["jti"]
    revoke_refresh_token(jti)
    return api.success({"revoked": True})


@app.route("/api/auth/me", methods=["GET"])
@limiter.limit("60/minute")
@jwt_required()
def api_auth_me():
    """GET /api/auth/me — access token 으로 현재 사용자 식별 정보."""
    identity = get_jwt_identity()
    claims = get_jwt()
    return api.success({
        "user_id": identity,
        "role": claims.get("role"),
        "client_id": claims.get("client_id"),
    })


# ── 포트 스캔 API (5단계) ────────────────────────────────────────────────────


def _running_scan_count() -> int:
    """현재 'pending'/'running' 상태 scan 개수 — 동시성 가드용."""
    conn = db_conn()
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM scans WHERE status IN ('pending', 'running')"
        ).fetchone()[0]
    finally:
        conn.close()


def run_scan_pipeline(target_id: int) -> None:
    """포트 스캔 워크플로 — 백그라운드 Thread 진입점.

    9-6 단계 구성 (단계별 try/except 격리 — 한 단계 실패해도 다음 진행):
    1) port_scanner.run_scan       (권한 검사 + nmap + scan_results 저장)
    2) cve_analyzer.analyze_scan_cves       (NVD 조회 + vulnerabilities 저장)
    3) http_prober.probe_scan_http          (HTTP 응답 헤더 + 기술 스택)
    4) endpoints_scanner.scan_endpoints_for_scan (wordlist endpoint 검사)
    5) tls_inspector.inspect_scan_tls        (인증서 + cipher + TLS 버전)
    6) asm_risk.apply_asm_risk              (ASM CVSS 점수 부여 + KISA)
    7) risk_calculator.assess_scan_risk     (CVE+ASM 통합 max + scan_summary)
    8) KISA 4단계 이상이면 send_scan_alert (텔레그램 알림)

    부분 실패 정책 (G4): 외부 의존(NVD/대상 서버) 실패에 강건. CVE 가 NVD
    장애로 실패해도 ASM 알림 가능, 일부 ASM 단계 실패해도 부분 데이터로 등급 산출.
    """
    target_row = get_scan_target(target_id)
    if not target_row:
        return

    scan_id = run_scan(target_id)
    if not scan_id:
        return

    # 단계별 격리 — 한 단계 예외가 다른 단계를 막지 않도록.
    pipeline_steps = [
        ("CVE",         lambda: analyze_scan_cves(scan_id)),
        ("HTTP probes", lambda: probe_scan_http(scan_id)),
        ("endpoints",   lambda: scan_endpoints_for_scan(scan_id)),
        ("TLS",         lambda: inspect_scan_tls(scan_id)),
        ("ASM risk",    lambda: apply_asm_risk(scan_id)),
    ]
    for step_name, step_fn in pipeline_steps:
        try:
            step_fn()
        except Exception:
            logger.exception("[scan_id=%s] %s 단계 실패 — 다음 단계 진행",
                             scan_id, step_name)

    # 등급 산출 — 부분 데이터로라도 시도. 실패 시 알림 0.
    try:
        summary = assess_scan_risk(scan_id)
    except Exception:
        logger.exception("[scan_id=%s] risk 산출 실패", scan_id)
        return

    # 10단계: KISA 4+ 일 때 Claude AI 위협 분석 (단계별 격리, 9-6 패턴).
    # AI 실패해도 알림 발송은 계속 진행. 성공 시 분석 결과를 summary 에 주입.
    # 조치 방안(immediate/midterm)은 알림 본문에 리스트로 넣지 않지만, 알림 측에서
    # "조치 방안 존재 여부"를 판단할 수 있도록 summary 에 함께 병합한다.
    # 상세 리스트 노출은 대시보드(_build_server_card → server_vulnerabilities.html) 전담.
    if summary.get("kisa_level", 0) >= 4:
        try:
            ai_result = analyze_scan_with_claude(scan_id)
            if ai_result:
                summary["executive_summary"] = ai_result.get("executive_summary") or ""
                summary["immediate_actions"] = ai_result.get("immediate_actions") or []
                summary["midterm_actions"] = ai_result.get("midterm_actions") or []
        except Exception:
            logger.exception("[scan_id=%s] AI 분석 단계 실패 — 알림은 진행", scan_id)

        # 해당 고객사 텔레그램이 설정된 경우에만 그 채널로만 발송 (운영자 채널 X)
        client_ch = resolve_client_channel(target_row["customer_id"])
        if client_ch is None:
            logger.info("[scan_id=%s] 고객사(customer_id=%s) 텔레그램 미설정 — 스캔 알림 건너뜀",
                        scan_id, target_row["customer_id"])
        else:
            try:
                send_scan_alert(target_row["target"], summary, scan_id, channels=[client_ch])
            except Exception:
                logger.exception("[scan_id=%s] 텔레그램 알림 발송 실패", scan_id)

        # 이메일 알림 — 텔레그램 설정 여부와 무관하게 발송 (notification_email → 가입 email fallback).
        # 텔레그램 if/else 블록 바깥에 두어 텔레그램 미설정 고객도 이메일을 받도록 한다.
        try:
            send_immediate_email(
                target_row["customer_id"], target_row["target"], summary, scan_id,
            )
        except Exception:
            logger.exception("[scan_id=%s] 이메일 알림 발송 실패", scan_id)


@app.route("/api/scan/start", methods=["POST"])
@limiter.limit("10/minute")
@jwt_admin_required
def api_scan_start():
    """POST /api/scan/start — body: {"target_id": int}.

    202 Accepted + 폴링 URL. 동시 스캔 제한 초과 시 409.
    """
    req = ScanStartRequest.model_validate(request.get_json(silent=True) or {})
    target_id = req.target_id

    if not is_target_authorized(target_id):
        raise ForbiddenError("스캔 권한이 없는 대상입니다.",
                             code="TARGET_NOT_AUTHORIZED")

    if _running_scan_count() >= SCAN_MAX_CONCURRENT:
        raise ConflictError(
            "동시 스캔 제한 초과 — 잠시 후 다시 시도해주세요.",
            code="SCAN_LIMIT_EXCEEDED",
            detail={"limit": SCAN_MAX_CONCURRENT},
        )

    Thread(target=run_scan_pipeline, args=(target_id,), daemon=True).start()
    return api.success({
        "status": "queued",
        "target_id": target_id,
        "poll_url": f"/api/scan/list?target_id={target_id}&latest=1",
    }, status=202)


@app.route("/api/scan/list")
@limiter.limit("120/minute")
@jwt_login_required
def api_scan_list():
    """GET /api/scan/list?target_id=X[&latest=1][&limit=10] — target 의 scan 목록.

    role 분기: admin 은 모든 target 조회 가능, client 는 자기 customer_id 만.
    """
    req = ScanListRequest.model_validate(request.args.to_dict())
    target_id = req.target_id

    target = get_scan_target(target_id)
    if not target:
        raise NotFoundError("target 미존재", code="TARGET_NOT_FOUND")

    claims = get_jwt()
    if claims.get("role") == "client":
        if target["customer_id"] != claims.get("client_id"):
            raise ForbiddenError("해당 target 조회 권한이 없습니다.")

    limit = 1 if bool(req.latest) else req.limit

    conn = db_conn()
    try:
        rows = conn.execute(
            """
            SELECT id, status, started_at, finished_at
              FROM scans
             WHERE target_id = ?
             ORDER BY id DESC
             LIMIT ?
            """,
            (target_id, limit),
        ).fetchall()
    finally:
        conn.close()

    return api.success({
        "target_id": target_id,
        "scans": [
            {
                "scan_id": r["id"],
                "status": r["status"],
                "started_at": r["started_at"],
                "finished_at": r["finished_at"],
            }
            for r in rows
        ],
    })


@app.route("/api/scan/targets")
@limiter.limit("60/minute")
@jwt_login_required
def api_scan_targets():
    """GET /api/scan/targets — role 분기.

    admin: 전체 target / client: 자기 customer_id 의 target 만.
    """
    claims = get_jwt()
    conn = db_conn()
    try:
        if claims.get("role") == "admin":
            rows = conn.execute(
                """
                SELECT id, customer_id, target, target_type, authorized,
                       authorized_at, authorized_by, created_at
                  FROM scan_targets
                 ORDER BY id DESC
                """
            ).fetchall()
        else:
            client_id = claims.get("client_id")
            rows = conn.execute(
                """
                SELECT id, customer_id, target, target_type, authorized,
                       authorized_at, authorized_by, created_at
                  FROM scan_targets
                 WHERE customer_id = ?
                 ORDER BY id DESC
                """,
                (client_id,),
            ).fetchall()
    finally:
        conn.close()

    return api.success({"targets": [dict(r) for r in rows]})


# ── 6.5 도메인 인증 — 자산 등록 / 검증 / 삭제 ─────────────────────────────────


def _verification_response(target_id: int, target_value: str, token: str | None) -> dict:
    """등록/조회 응답에 공통으로 포함되는 verification 가이드."""
    record_name = verification_record_name(target_value)
    record_value = verification_record_value(token or "")
    return {
        "method": "dns_txt",
        "record_name": record_name,
        "record_type": "TXT",
        "record_value": record_value,
        "instructions": (
            f"도메인 DNS 관리자에게 다음 TXT 레코드 추가를 요청하세요:\n"
            f"  Name:  {record_name}\n"
            f"  Type:  TXT\n"
            f"  Value: {record_value}\n"
            f"DNS 전파 (TTL 만큼 대기) 후 "
            f"POST /api/scan/targets/{target_id}/verify 호출."
        ),
    }


@app.route("/api/scan/targets", methods=["POST"])
@limiter.limit("30/minute")
@jwt_login_required
def api_scan_targets_register():
    """POST /api/scan/targets — 자산 등록 + 검증 토큰 발급 (6.5).

    body: {"target": "<domain>", "target_type": "domain", "customer_id"?: int}
    role 분기: admin 은 customer_id 명시 / client 는 자기 client_id 자동.
    """
    req = TargetRegisterRequest.model_validate(request.get_json(silent=True) or {})

    if req.target_type != "domain":
        raise ValidationError(
            "현재 도메인 자산만 지원합니다 (target_type='domain' 만 허용).",
            code="IP_NOT_SUPPORTED",
            status=400,
        )

    # A-6: 세션 라우트(settings_domain_add)와 동일한 형식 검증 —
    # 공백/특수문자/IP/라벨 없는 값이 scan_targets 에 저장되는 것을 차단.
    if not is_valid_domain(req.target):
        raise ValidationError(
            "올바른 도메인 형식이 아닙니다. (예: example.com)",
            code="INVALID_DOMAIN",
            status=400,
        )

    claims = get_jwt()
    role = claims.get("role")
    if role == "admin":
        if req.customer_id is None:
            raise ValidationError(
                "관리자는 customer_id 를 명시해야 합니다.",
                code="CUSTOMER_ID_REQUIRED",
                status=400,
            )
        customer_id = req.customer_id
    else:
        customer_id = claims.get("client_id")
        if customer_id is None:
            raise ForbiddenError("client_id 가 토큰에 포함되어 있지 않습니다.")

    existing = find_target_by_customer_and_name(customer_id, req.target)
    if existing:
        raise ConflictError(
            "이미 등록된 자산입니다.",
            code="TARGET_ALREADY_REGISTERED",
            detail={"target_id": existing["id"], "status": existing.get("status")},
        )

    token = secrets.token_urlsafe(32)
    target_id = register_scan_target(
        customer_id=customer_id,
        target=req.target,
        target_type=req.target_type,
        verification_token=token,
    )
    return api.success({
        "target_id": target_id,
        "target": req.target,
        "target_type": req.target_type,
        "customer_id": customer_id,
        "status": "pending",
        "verification": _verification_response(target_id, req.target, token),
    })


@app.route("/api/scan/targets/<int:target_id>/verification", methods=["GET"])
@limiter.limit("60/minute")
@jwt_login_required
def api_target_verification_status(target_id: int):
    """GET /api/scan/targets/<id>/verification — 인증 상태 + 가이드."""
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("자산이 존재하지 않습니다.", code="TARGET_NOT_FOUND")

    claims = get_jwt()
    if claims.get("role") == "client":
        if target["customer_id"] != claims.get("client_id"):
            raise ForbiddenError("해당 자산 조회 권한이 없습니다.")

    return api.success({
        "target_id": target_id,
        "target": target["target"],
        "customer_id": target["customer_id"],
        "status": target["status"],
        "authorized": bool(target["authorized"]),
        "verification_attempts": target["verification_attempts"],
        "last_verification_at": target["last_verification_at"],
        "verification": _verification_response(
            target_id, target["target"], target["verification_token"],
        ),
    })


def _notify_domain_verified(customer_id: int, domain: str) -> None:
    """도메인 인증 성공 시 고객사에 텔레그램 + 이메일 알림 발송.

    '인증 확인' 버튼(즉시 경로)과 백그라운드 워커
    (scheduler.background_verify_pending_targets)가 동일한 알림 UX 를 갖도록,
    양쪽 채널 알림을 동일하게 발송한다.

    두 채널은 서로 독립 — 한쪽 미설정/실패가 다른 쪽을 막지 않는다(각 try/except 격리).
    텔레그램·이메일 미설정 고객은 조용히 skip.
    호출자는 실제로 pending→verified 전환에 성공(멱등 가드 통과)했을 때만 호출해
    중복 발송을 방지한다.
    """
    # 텔레그램 — 고객사 채널 미설정 시 resolve_client_channel 이 None 반환 → skip
    try:
        channel = resolve_client_channel(customer_id)
        if channel is None:
            logger.info(
                "customer_id=%s 텔레그램 미설정 — 인증 알림 건너뜀", customer_id)
        else:
            from utils.timezone import now_kst
            when = now_kst().strftime("%Y-%m-%d %H:%M")
            message = (
                f"✅ 도메인 인증 완료\n"
                f"도메인: {domain}\n"
                f"시각: {when} (KST)"
            )
            send_alert(message, channels=[channel])
    except Exception:
        logger.exception("customer_id=%s 인증 텔레그램 알림 실패", customer_id)

    # 이메일 — 텔레그램과 독립 (한쪽 실패가 다른 쪽을 막지 않음)
    try:
        send_domain_verified_email(customer_id, domain)
    except Exception:
        logger.exception("customer_id=%s 인증 이메일 알림 실패", customer_id)


def _perform_dns_verification(target: dict, authorized_by: str) -> dict:
    """DNS TXT 검증 시도 + 상태 부수효과 (mark verified / attempts++).

    JWT(`/api/scan/targets/<id>/verify`) 와 session(`/settings/domains/<id>/verify`)
    공용. authorized_by 만 호출자가 컨텍스트별로 구성 (JWT identity / session client id).

    반환 dict 의 'result' 키:
      'already_verified' | 'verified' | 'dns_lookup_failed' | 'no_record' | 'token_mismatch'
    추가 필드는 result 별로 상이 — _verify_response 가 api 응답으로 변환.
    """
    target_id = target["id"]

    if target["status"] == "verified" and target["authorized"] == 1:
        return {
            "result": "already_verified",
            "target_id": target_id,
            "authorized_at": target.get("authorized_at"),
        }

    record_name = verification_record_name(target["target"])
    expected_value = verification_record_value(target["verification_token"] or "")

    try:
        txt_values = resolve_txt(record_name)
    except DNSLookupError as e:
        increment_verification_attempts(target_id)
        return {"result": "dns_lookup_failed", "reason": str(e)}

    if not txt_values:
        attempts = increment_verification_attempts(target_id)
        return {
            "result": "no_record",
            "verification_attempts": attempts,
            "expected_record_name": record_name,
        }

    if expected_value not in txt_values:
        attempts = increment_verification_attempts(target_id)
        return {
            "result": "token_mismatch",
            "verification_attempts": attempts,
            "expected_value_prefix": "roa-rose=",
        }

    # 멱등 가드: status='pending' 일 때만 전환 성공(True). 버튼 경로와 백그라운드
    # 워커가 같은 건을 동시에 처리해도 UPDATE ... WHERE status='pending' 이 원자적으로
    # 직렬화되어 오직 한쪽만 True → 알림 1회만 발송 (중복 방지).
    newly_verified = mark_target_verified_if_pending(target_id, authorized_by)
    if newly_verified:
        _notify_domain_verified(target["customer_id"], target["target"])
    return {"result": "verified", "target_id": target_id}


def _verify_response(result: dict):
    """_perform_dns_verification 결과 dict → api.success/error 변환."""
    kind = result["result"]
    if kind == "verified":
        return api.success({
            "target_id": result["target_id"],
            "status": "verified",
            "authorized": True,
        })
    if kind == "already_verified":
        return api.success({
            "target_id": result["target_id"],
            "status": "verified",
            "authorized": True,
            "verified_at": result["authorized_at"],
        })
    if kind == "dns_lookup_failed":
        return api.error(
            "DNS_LOOKUP_FAILED",
            "DNS 조회 중 오류가 발생했습니다. 잠시 후 다시 시도해주세요.",
            status=503,
            detail={"reason": result["reason"]},
        )
    if kind == "no_record":
        return api.error(
            "DNS_RECORD_NOT_FOUND",
            "DNS TXT 레코드를 찾을 수 없습니다. TTL 이후 다시 시도해주세요.",
            status=400,
            detail={
                "verification_attempts": result["verification_attempts"],
                "expected_record_name": result["expected_record_name"],
            },
        )
    if kind == "token_mismatch":
        return api.error(
            "TOKEN_MISMATCH",
            "DNS TXT 레코드는 발견됐으나 토큰이 일치하지 않습니다.",
            status=400,
            detail={
                "verification_attempts": result["verification_attempts"],
                "expected_value_prefix": result["expected_value_prefix"],
            },
        )
    raise ValueError(f"unknown verify result: {kind}")


@app.route("/api/scan/targets/<int:target_id>/verify", methods=["POST"])
@limiter.limit("5/minute")
@jwt_login_required
def api_target_verify(target_id: int):
    """POST /api/scan/targets/<id>/verify — DNS TXT 조회 후 인증."""
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("자산이 존재하지 않습니다.", code="TARGET_NOT_FOUND")

    claims = get_jwt()
    role = claims.get("role")
    if role == "client":
        if target["customer_id"] != claims.get("client_id"):
            raise ForbiddenError("해당 자산 인증 권한이 없습니다.")

    authorized_by = f"jwt:{role}:{get_jwt_identity()}"
    return _verify_response(_perform_dns_verification(target, authorized_by))


@app.route("/api/scan/targets/<int:target_id>", methods=["DELETE"])
@limiter.limit("10/minute")
@jwt_login_required
def api_target_delete(target_id: int):
    """DELETE /api/scan/targets/<id> — 자산 제거. running scan 있으면 409."""
    target = get_target_for_verification(target_id)
    if not target:
        raise NotFoundError("자산이 존재하지 않습니다.", code="TARGET_NOT_FOUND")

    claims = get_jwt()
    if claims.get("role") == "client":
        if target["customer_id"] != claims.get("client_id"):
            raise ForbiddenError("해당 자산 제거 권한이 없습니다.")

    running = count_running_scans_for_target(target_id)
    if running > 0:
        raise ConflictError(
            "진행 중인 스캔이 있어 자산을 제거할 수 없습니다.",
            code="SCAN_IN_PROGRESS",
            detail={"running_scans": running},
        )

    delete_scan_target(target_id)
    return api.success({"deleted": True, "target_id": target_id})


@app.route("/api/scan/<int:scan_id>")
@limiter.limit("60/minute")
@jwt_login_required
def api_scan_detail(scan_id: int):
    """GET /api/scan/<scan_id> — role 분기.

    6-6: get_scan_full_detail 로 4 connection → 1 connection 통합.
    admin: 모든 scan / client: target.customer_id == claims.client_id 인 scan 만.
    """
    detail = get_scan_full_detail(scan_id)
    if not detail:
        raise NotFoundError("scan 미존재", code="SCAN_NOT_FOUND")

    claims = get_jwt()
    if claims.get("role") == "client":
        if detail["target_customer_id"] != claims.get("client_id"):
            raise ForbiddenError("해당 scan 조회 권한이 없습니다.")

    # 7단계: summary 응답에 KISA + CVSS 표준 동시 표시
    # kisa_label, cvss_severity 두 키 추가. DB row(kisa_level/max_cvss) 기반 enrich.
    summary = detail["summary"]
    if summary:
        summary["kisa_label"] = kisa_label(summary.get("kisa_level") or 1)
        summary["cvss_severity"] = cvss_severity(summary.get("max_cvss"))
        # 9-5: asm_max_cvss 는 scan_summary 컬럼에 없고 summary_json 에 직렬화돼 있음.
        # JSON 파싱 후 응답 키로 노출 (DB 스키마 변경 0).
        sj = summary.get("summary_json")
        if sj:
            try:
                parsed = json.loads(sj)
                if "asm_max_cvss" in parsed:
                    summary["asm_max_cvss"] = parsed["asm_max_cvss"]
            except (ValueError, TypeError):
                pass  # 손상된 JSON 은 무시 — kisa_label/cvss_severity 는 유지

    # 8단계: vulnerabilities 항목에 mitre_techniques enrich.
    # cwe_id 는 DB 컬럼으로 자동 포함됨. 미매핑/None 은 빈 배열.
    vulnerabilities = detail["vulnerabilities"]
    for v in vulnerabilities:
        v["mitre_techniques"] = techniques_for_cwe(v.get("cwe_id"))

    # 9-5: ASM 응답 enrich — endpoints / tls / http_probes 각 row 에 cvss_severity 라벨.
    http_probes = detail["http_probes"]
    for p in http_probes:
        p["cvss_severity"] = cvss_severity(p.get("cvss_score"))
    endpoints = detail["endpoints"]
    for ep in endpoints:
        ep["cvss_severity"] = cvss_severity(ep.get("cvss_score"))
    tls = detail["tls"]
    for t in tls:
        t["cvss_severity"] = cvss_severity(t.get("cvss_score"))

    # 10단계: ai_analysis 응답 키 — KISA 4+ 스캔에 한해 dict, 그 외 null.
    ai_analysis = get_scan_analysis(scan_id)

    return api.success({
        "scan_id": scan_id,
        "summary": summary,
        "results": detail["results"],
        "vulnerabilities": vulnerabilities,
        "http_probes": http_probes,
        "endpoints": endpoints,
        "tls": tls,
        "ai_analysis": ai_analysis,
    })


# ── Jinja 필터 ──────────────────────────────────────────────────────────────


@app.template_filter("fmt_score")
def fmt_score(v):
    try:
        return f"{float(v):.1f}"
    except (TypeError, ValueError):
        return "-"


# AI 조치 방안 실행 주체 태그 → 배지 스타일. 프롬프트(_SYSTEM_PROMPT)가 생성하는
# "[직접 가능] " / "[전문가 필요] " 접두사와 1:1 대응.
_ACTION_TAG_STYLES: dict[str, str] = {
    "직접 가능": "bg-success",    # 운영자가 스스로 처리 가능 — 성공 톤
    "전문가 필요": "bg-primary",  # 업체/전문가 위임 필요 — 안내 톤
}


@app.template_filter("action_tag")
def action_tag(v) -> dict:
    """AI 조치 문자열 → {"tag", "badge_class", "text"} 로 분해.

    "[직접 가능] 비밀번호를 변경하세요." → tag="직접 가능", text="비밀번호를 변경하세요."
    태그가 없거나 알 수 없는 태그면 tag=None + 원문 그대로 (하위 호환 —
    태그 규칙 도입 이전에 저장된 과거 스캔 결과도 에러 없이 표시).
    """
    text = "" if v is None else str(v)
    stripped = text.strip()
    if stripped.startswith("["):
        end = stripped.find("]")
        if end != -1:
            tag = stripped[1:end].strip()
            if tag in _ACTION_TAG_STYLES:
                return {
                    "tag": tag,
                    "badge_class": _ACTION_TAG_STYLES[tag],
                    "text": stripped[end + 1:].strip(),
                }
    return {"tag": None, "badge_class": "", "text": text}


# 종합 권고 중복 판정 — 앞 N자 일치 시 같은 조치로 간주.
# 자연어 유사도 매칭은 과함 (오탐 시 실제 조치가 화면에서 사라지는 쪽이 더 위험).
_ACTION_DUP_PREFIX_LEN = 15


def _action_body(v) -> str:
    """조치 문자열에서 실행 주체 태그를 제거한 본문만 반환 (비교용 정규화)."""
    return action_tag(v)["text"].strip()


@app.template_filter("residual_actions")
def residual_actions(actions, findings) -> list:
    """immediate/midterm 조치 중 top_findings[].action 과 겹치지 않는 항목만 반환.

    top_findings 카드에 이미 표시된 조치를 "종합 권고"에서 반복하지 않기 위한 필터.
    판정 규칙 (단순 — 오탐보다 미탐이 안전):
      1) 태그 제거 후 한쪽이 다른 쪽을 문자열로 포함하면 중복
      2) 앞 15자가 같으면 중복
    """
    covered = [_action_body(f.get("action")) for f in (findings or [])
               if isinstance(f, dict) and f.get("action")]
    out = []
    for a in actions or []:
        body = _action_body(a)
        if not body:
            continue
        dup = False
        for c in covered:
            if not c:
                continue
            if body in c or c in body:
                dup = True
                break
            if body[:_ACTION_DUP_PREFIX_LEN] == c[:_ACTION_DUP_PREFIX_LEN]:
                dup = True
                break
        if not dup:
            out.append(a)
    return out


@app.template_filter("fmt_dt")
def fmt_dt(v):
    """UTC timestamp(string/datetime) → KST 'YYYY-MM-DD HH:MM' 표시.

    백엔드는 SQLite CURRENT_TIMESTAMP (UTC) 저장 — 화면 표시 시점에만 변환.
    naive datetime 은 UTC 로 간주. 변환 실패 시 원본 string 반환 (안전 fallback).
    """
    if not v:
        return "-"
    from datetime import datetime
    from utils.timezone import KST
    try:
        if isinstance(v, datetime):
            dt = v
        else:
            s = str(v)[:19].replace("T", " ")
            dt = datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
        if dt.tzinfo is None:
            from datetime import timezone
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(KST).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(v)[:19].replace("T", " ")


@app.route("/my/delete-account", methods=["POST"])
# 6차 참고-12: 탈퇴는 비밀번호 확인을 동반한다 — 무제한이면 로그인 세션을
# 탈취한 뒤 이 폼으로 비밀번호를 시도할 수 있다 (되돌릴 수 없는 처리).
@limiter.limit("5/minute", methods=["POST"])
@client_required
def delete_account():
    """계정 탈퇴 — 계정 데이터 삭제 + 로그아웃 을 통합 처리.

    고객의 자발적 종료 경로. 비밀번호 재확인 후 진행한다.
    """
    client_id = session.get("client_id")
    username = session.get("user", "")
    password = request.form.get("password", "")

    if not password:
        flash("계정 탈퇴를 위해 비밀번호를 입력해주세요.", "danger")
        return redirect(url_for("client_settings"))

    client = authenticate_client(username, password)
    if not client or client["id"] != client_id:
        flash("비밀번호가 일치하지 않습니다.", "danger")
        return redirect(url_for("client_settings"))

    try:
        delete_client_data(client_id)
    except Exception as e:
        app.logger.error("계정 탈퇴 처리 실패: %s", e)
        flash("계정 탈퇴 처리 중 오류가 발생했습니다. 관리자에게 문의해주세요.", "danger")
        return redirect(url_for("client_settings"))

    session.clear()
    flash("계정 탈퇴가 완료되었습니다. 이용해주셔서 감사합니다.", "success")
    return redirect(url_for("login"))


# ── IR 플레이북 블루프린트 등록 (추가 기능, 기존 라우트 비침습) ──────────────
from playbook_routes import register_playbook  # noqa: E402

register_playbook(app)


if __name__ == "__main__":
    # 12-1 (B201/B104): 환경변수 기반 — 운영 안전.
    # 운영은 gunicorn 으로 기동 (이 블록 미사용). 로컬 dev 직접 실행 시 기본 안전값.
    # FLASK_DEBUG=1 + FLASK_HOST=0.0.0.0 명시 시만 디버거 + 외부 노출.
    # .env 예시:
    #   FLASK_DEBUG=0      # 1로 두면 Werkzeug 디버거 노출 — 로컬 전용
    #   FLASK_HOST=127.0.0.1  # 0.0.0.0 으로 두면 LAN 노출 — 의도 시만
    app.run(
        host=os.getenv("FLASK_HOST", "127.0.0.1"),
        port=int(os.getenv("FLASK_PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG") == "1",
    )
