"""
scheduler.py — APScheduler를 이용한 자동화 스케줄러
1시간마다 main.run()을 자동 실행합니다.

사용법:
    python scheduler.py
"""

import logging
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.events import EVENT_JOB_EXECUTED, EVENT_JOB_ERROR

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

# 스케줄러 트리거 타임존과 날짜 산출 기준을 일치시키기 위한 상수.
# date.today() 는 OS 타임존(운영 GCP=UTC)을 따라 KST 트리거와 어긋나 전월 계산이
# 한 달 더 밀리는 버그가 있었음 → KST 기준 날짜로 통일.
KST = ZoneInfo("Asia/Seoul")

from main import run
from utils.file_manager import save_monthly_pdf
from alerts.telegram_alert import (
    client_telegram_channel,
    send_alert,
    send_compliance_report,
    send_daily_summary_for_group,
    send_ops_report,
    send_scan_daily_summary,
)
from alerts.email_alert import (
    send_compliance_report_email,
    send_daily_summary_email,
    send_domain_verified_email,
    send_scan_daily_summary_email,
)
from utils.db_manager import (
    avg_scan_duration_yesterday,
    count_kisa_4plus_yesterday,
    count_new_vulnerabilities_yesterday,
    count_nvd_cache_activity_yesterday,
    count_scans_yesterday,
    get_authorized_targets,
    get_client_by_id,
    get_clients,
    get_medium_threats_today_by_client,
    get_pending_domain_targets,
    get_scans_today_by_client,
    increment_verification_attempts,
    mark_target_verified_if_pending,
    monitoring_enabled,
    sum_ai_tokens_yesterday,
)

from utils.logging_setup import setup_logging
setup_logging()
logger = logging.getLogger(__name__)


def scheduled_run():
    """스케줄 실행 진입점 — 예외가 발생해도 스케줄러는 계속 동작"""
    logger.info("=== 자동 수집 실행 ===")
    try:
        run()
    except Exception as e:
        logger.error(f"자동 수집 오류: {e}", exc_info=True)


def daily_summary_run():
    """매일 17:00 — 주의 등급 이상(40점+, 경계·심각 포함) 일일 요약 발송 (고객사별).

    이전: 운영자 보고(daily_ops_report_run) 통합 호출 → 폐지 (수동 호출만).
    """
    logger.info("=== 일일 위협 요약 발송 ===")
    try:
        from analyzers.threat_analyzer import analyze_medium_threats_deduped

        groups = get_medium_threats_today_by_client(hours=24)
        by_cid = {g["client_id"]: g for g in groups if g.get("client_id")}
        total = sum(len(g["threats"]) for g in groups)
        logger.info("  중간 위험도 항목: %d건 / %d개 그룹", total, len(groups))

        # 심각-1 대체 추적(일일): 월간 job 은 매월 1일뿐이라 감지가 늦다.
        # 전체 미부여 건수를 매일 남겨 그룹 부여 실패를 조기에 드러낸다.
        try:
            from analyzers.correlation_engine import count_ungrouped_events
            ungrouped = count_ungrouped_events()
            if ungrouped:
                logger.warning(
                    "  그룹 미부여 이벤트 %d건(전체) — 월간 PDF 상관분석에서 "
                    "제외되는 대상.",
                    ungrouped)
        except Exception:
            logger.exception("  그룹 미부여 집계 실패")

        # 전체 위협을 모아 (source, type) 기준 중복 제거 후 1회 분석 → API 비용 절약
        all_threats = [t for g in groups for t in g["threats"]]
        analyses = analyze_medium_threats_deduped(all_threats) if all_threats else {}
        logger.info("  Claude 분석 완료: %d건 (중복 제거 후)", len(analyses))

        # 활성 client 순회 — 텔레그램 설정된 고객사 채널로만 발송 (운영자 채널 X).
        # 위협 0건 고객사도 "특이사항 없음" 발송 (단, 텔레그램 미설정이면 조용히 skip).
        for client_row in get_clients(active_only=True):
            cid = client_row["id"]
            # 감시 게이트 — 비활성·미인증 계정은 요약 미발송
            if not monitoring_enabled(client_row):
                logger.info("  client #%s 감시 비활성 — 일일 요약 건너뜀", cid)
                continue

            # 이메일 일일 보고 — 텔레그램 설정 여부와 무관하게 발송.
            # 텔레그램 미설정 시 아래에서 continue 되므로, 그 전에 이메일을 먼저 발송한다.
            # 수신자는 email_alert 내부에서 notification_email → 가입 email 로 fallback.
            email_group = by_cid.get(cid) or {
                "client_id": cid,
                "company_name": client_row.get("company_name"),
                "threats": [],
            }
            try:
                send_daily_summary_email(email_group, analyses=analyses)
            except Exception:
                logger.exception("  client #%s 이메일 일일 보고 발송 실패", cid)

            client_ch = client_telegram_channel(
                client_row.get("telegram_token"),
                client_row.get("telegram_chat_id"),
            )
            if client_ch is None:
                logger.info("  %s: 텔레그램 미설정 — 일일 요약 건너뜀",
                            client_row.get("company_name") or f"client #{cid}")
                continue
            group = by_cid.get(cid) or {
                "client_id": cid,
                "company_name": client_row.get("company_name"),
                "threats": [],
            }
            logger.info("  %s: %d건",
                          group["company_name"] or f"client #{cid}",
                          len(group["threats"]))
            # client 별 격리 — 한 고객 발송 실패가 나머지 고객 요약을 막지 않는다
            # (scan_daily_summary_run 텔레그램 경로와 동일 패턴)
            try:
                send_daily_summary_for_group(
                    group, analyses=analyses, channels=[client_ch])
            except Exception:
                logger.exception("  client #%s 텔레그램 일일 요약 발송 실패", cid)
    except Exception as e:
        logger.error("일일 요약 오류: %s", e, exc_info=True)


def scan_daily_summary_run():
    """매일 17:01 — 스캔/CVE 전용 일일 요약 발송 (고객사별).

    CTI 일일 요약(17:00, daily_summary_run)과 완전히 별개의 메시지다.
    두 작업은 서로의 데이터/발송을 참조하지 않으며 실패도 격리된다.
    오늘(KST) CVE 1건 이상 스캔이 후보 — 즉시 알림 발송 여부와 무관하게 포함.
    """
    logger.info("=== 일일 스캔 요약 발송 ===")
    try:
        date_label = datetime.now(KST).strftime("%Y-%m-%d")
        groups = get_scans_today_by_client()
        by_cid = {g["client_id"]: g for g in groups}
        logger.info("  취약점 발견 스캔: %d개 고객사", len(groups))

        # 활성 client 순회 — 후보 0건 고객사도 "특이사항 없음" 발송 (CTI 패턴 동일)
        for client_row in get_clients(active_only=True):
            cid = client_row["id"]
            # 감시 게이트 — 비활성·미인증 계정은 요약 미발송
            if not monitoring_enabled(client_row):
                logger.info("  client #%s 감시 비활성 — 일일 스캔 요약 건너뜀", cid)
                continue
            group = by_cid.get(cid) or {
                "client_id": cid,
                "company_name": client_row.get("company_name"),
                "scans": [],
            }

            # 이메일 — 텔레그램 설정 여부와 무관하게 발송 (CTI 와 동일 순서)
            try:
                send_scan_daily_summary_email(group, date_label)
            except Exception:
                logger.exception("  client #%s 이메일 일일 스캔 요약 발송 실패", cid)

            client_ch = client_telegram_channel(
                client_row.get("telegram_token"),
                client_row.get("telegram_chat_id"),
            )
            if client_ch is None:
                logger.info("  %s: 텔레그램 미설정 — 일일 스캔 요약 건너뜀",
                            client_row.get("company_name") or f"client #{cid}")
                continue
            logger.info("  %s: 스캔 %d건",
                        group["company_name"] or f"client #{cid}",
                        len(group["scans"]))
            try:
                send_scan_daily_summary(group, date_label, channels=[client_ch])
            except Exception:
                logger.exception("  client #%s 텔레그램 일일 스캔 요약 발송 실패", cid)
    except Exception as e:
        logger.error("일일 스캔 요약 오류: %s", e, exc_info=True)


def _send_domain_verified_alert(customer_id: int, domain: str) -> None:
    """배경 인증 성공 시 고객사 텔레그램 채널로 평문 알림 발송.

    텔레그램 미설정 고객은 조용히 skip (운영자 채널 X — 사용자 결정 D).
    """
    try:
        client = get_client_by_id(customer_id) or {}
    except Exception:
        logger.exception("  client_id=%d 조회 실패 — 알림 건너뜀", customer_id)
        return
    channel = client_telegram_channel(
        client.get("telegram_token"), client.get("telegram_chat_id"),
    )
    if channel is None:
        logger.info(
            "  customer_id=%d 텔레그램 미설정 — 인증 알림 건너뜀", customer_id)
        return
    from utils.timezone import now_kst
    when = now_kst().strftime("%Y-%m-%d %H:%M")
    message = (
        f"✅ 도메인 인증 완료\n"
        f"도메인: {domain}\n"
        f"시각: {when} (KST)"
    )
    try:
        send_alert(message, channels=[channel])
    except Exception:
        logger.exception("  customer_id=%d 인증 알림 발송 실패", customer_id)


def background_verify_pending_targets():
    """매 10분 — status='pending' 도메인 자산 자동 DNS 인증 + 텔레그램/이메일 알림.

    - 5분 이상 경과한 자산만 대상 (TTL 전파 대기)
    - 멱등 UPDATE (WHERE status='pending') — 중복 알림 방지
    - DNS 실패 시 verification_attempts 만 증가, status 유지
    - 알림은 텔레그램·이메일 독립 발송 — 텔레그램 미설정 고객도 이메일은
      수신한다 (W-16: 옛 '알림 발송 없음' 서술은 이메일 채널 추가 이전의 stale)
    """
    logger.info("=== 백그라운드 도메인 인증 시작 ===")
    try:
        from utils.dns_verifier import (
            DNSLookupError,
            resolve_txt,
            verification_record_name,
            verification_record_value,
        )
    except ImportError:
        logger.exception("  dns_verifier import 실패 — 배경 인증 건너뜀")
        return

    try:
        targets = get_pending_domain_targets(min_age_minutes=5)
    except Exception:
        logger.exception("  pending 자산 조회 실패")
        return

    success = 0
    failed = 0
    for t in targets:
        target_id = t["id"]
        record_name = verification_record_name(t["target"])
        expected = verification_record_value(t["verification_token"] or "")
        try:
            txt_values = resolve_txt(record_name)
        except DNSLookupError as e:
            logger.warning("  target_id=%d DNS 조회 실패: %s", target_id, e)
            try:
                increment_verification_attempts(target_id)
            except Exception:
                logger.exception("  target_id=%d attempts 증가 실패", target_id)
            failed += 1
            continue
        except Exception:
            logger.exception("  target_id=%d 예상치 못한 검증 오류", target_id)
            failed += 1
            continue

        if not txt_values or expected not in txt_values:
            try:
                increment_verification_attempts(target_id)
            except Exception:
                logger.exception("  target_id=%d attempts 증가 실패", target_id)
            continue

        try:
            updated = mark_target_verified_if_pending(
                target_id, authorized_by="background_worker")
        except Exception:
            logger.exception("  target_id=%d mark 실패", target_id)
            failed += 1
            continue

        if updated:
            success += 1
            # 텔레그램·이메일 각각 독립 발송 — 한쪽 실패가 다른 쪽을 막지 않는다.
            try:
                _send_domain_verified_alert(t["customer_id"], t["target"])
            except Exception:
                logger.exception(
                    "  customer_id=%s 인증 텔레그램 알림 실패", t["customer_id"])
            try:
                send_domain_verified_email(t["customer_id"], t["target"])
            except Exception:
                logger.exception(
                    "  customer_id=%s 인증 이메일 알림 실패", t["customer_id"])

    logger.info(
        "  배경 인증: 시도=%d, 성공=%d, 실패=%d",
        len(targets), success, failed,
    )


def daily_ops_report_run():
    """일일 운영 보고 발송 (운영자 채널만, 고객사 X) — 자동 발송 폐지.

    스케줄러 등록 제거됨. 수동 호출 / 외부 트리거용으로만 보존.
    """
    logger.info("=== 일일 운영 보고 발송 ===")
    try:
        from utils.timezone import now_kst
        yesterday = (now_kst() - timedelta(days=1)).strftime("%Y-%m-%d")
        stats = {
            "date_str": yesterday,
            "total_scans": count_scans_yesterday(),
            "kisa_4plus": count_kisa_4plus_yesterday(),
            "ai_tokens": sum_ai_tokens_yesterday(),  # None 가능 (graceful)
            "new_cves": count_new_vulnerabilities_yesterday(),
            "nvd_calls": count_nvd_cache_activity_yesterday(),
            "avg_scan_duration_sec": avg_scan_duration_yesterday(),
        }
        logger.info(
            "  스캔 %d건 / KISA 4+ %d건 / 신규 CVE %d건",
            stats["total_scans"], stats["kisa_4plus"], stats["new_cves"],
        )
        send_ops_report(stats)
    except Exception as e:
        logger.error("일일 운영 보고 오류: %s", e, exc_info=True)


def monthly_report_run():
    """월초 PDF 월간 리포트 생성 (매월 1일 00:05)"""
    logger.info("=== 월간 PDF 리포트 생성 시작 ===")
    try:
        # 이전 달 리포트 생성 (1일 자정에 실행되므로 전월 데이터 대상)
        # KST 기준 날짜 — OS 타임존(UTC) 의존 제거 (트리거 타임존과 일치)
        today = datetime.now(KST).date()
        if today.month == 1:
            year, month = today.year - 1, 12
        else:
            year, month = today.year, today.month - 1
        path = save_monthly_pdf(year, month)
        logger.info("  PDF 저장 완료: %s", path)
    except ImportError:
        logger.warning("  reportlab 미설치 — PDF 생성 건너뜀 (pip install reportlab)")
    except Exception as e:
        logger.error("월간 리포트 오류: %s", e, exc_info=True)


def scheduled_scan_run():
    """매일 08:00 / 13:00 KST — 활성 client 의 인증된 target 자동 포트 스캔.

    - get_authorized_targets() 로 active=1 + authorized=1 만 순회
    - run_scan_pipeline 직접 호출 (sync) — 동시 1개 자연 보장
    - SCAN_MAX_CONCURRENT 도달 시 해당 target skip
    - 각 target 실패 시 격리 + 다음 진행
    """
    logger.info("=== 자동 포트 스캔 시작 ===")
    try:
        from app import run_scan_pipeline, _running_scan_count, SCAN_MAX_CONCURRENT
    except ImportError:
        logger.exception("  app import 실패 — 자동 스캔 건너뜀")
        return

    targets = get_authorized_targets()
    logger.info("  대상 target: %d개", len(targets))

    started = 0
    skipped = 0
    failed = 0
    for t in targets:
        # 감시 게이트 — scripts/run_scheduled_scan.py 와 동일 정책.
        # DNS 인증만으로는 스캔이 돌지 않는다 (활성·이메일 인증 계정 필요).
        owner = get_client_by_id(t.get("customer_id")) if t.get("customer_id") else None
        if not monitoring_enabled(owner):
            logger.info("  target_id=%d 감시 비활성 — 스캔 건너뜀", t["id"])
            skipped += 1
            continue
        if _running_scan_count() >= SCAN_MAX_CONCURRENT:
            logger.info(
                "  동시 스캔 제한 도달(>=%d) — target_id=%d skip",
                SCAN_MAX_CONCURRENT, t["id"],
            )
            skipped += 1
            continue
        try:
            run_scan_pipeline(t["id"])
            started += 1
        except Exception:
            logger.exception(
                "  target_id=%d 자동 스캔 실패 — 다음 target 진행", t["id"])
            failed += 1

    logger.info(
        "  자동 스캔 결과: started=%d, skipped=%d, failed=%d",
        started, skipped, failed,
    )


def siem_compliance_report_run():
    """SIEM-4: 매월 1일 07:30 — client별 월간 보안 보고서 텔레그램 + 이메일 발송.

    각 client try/except 격리 — 1개 실패가 전체 막지 않음 (D24).
    2026-05-16: 디스크 캐싱 제거 — BytesIO 즉시 생성 후 발송.
    두 채널 중 하나라도 성공하면 sent, 둘 다 미설정/실패면 skipped 로 집계.
    """
    logger.info("=== SIEM 월간 보안 보고서 발송 시작 (텔레그램 + 이메일) ===")
    try:
        from utils.compliance_pdf import build_compliance_pdf
    except ImportError:
        logger.warning("  reportlab 미설치 — 월간 보안 보고서 건너뜀")
        return

    # KST 기준 날짜 — OS 타임존(UTC) 의존 제거 (트리거 타임존과 일치)
    today = datetime.now(KST).date()
    if today.month == 1:
        year, month = today.year - 1, 12
    else:
        year, month = today.year, today.month - 1

    clients = get_clients(active_only=True)
    sent = 0
    skipped = 0
    failed = 0
    for c in clients:
        cid = c["id"]
        # 감시 게이트 — 비활성·미인증 계정은 월간 보고서 미생성·미발송
        if not monitoring_enabled(c):
            logger.info("  client_id=%d 감시 비활성 — 월간 보고서 건너뜀", cid)
            skipped += 1
            continue
        # 심각-1 대체 추적: PDF §4 는 그룹 미부여(NULL) 이벤트를 제외한다
        # (자산 오분류·내부 ID 노출 방지). 제외분이 있으면 그룹 부여 경로가
        # 실패하고 있다는 뜻이라 운영자에게 남긴다 — 고객 문서는 깨끗하게,
        # 존재는 계속 추적.
        try:
            from analyzers.correlation_engine import count_ungrouped_events
            ungrouped = count_ungrouped_events(cid, year, month)
            if ungrouped:
                logger.warning(
                    "  client_id=%d 그룹 미부여 이벤트 %d건 — 월간 PDF §4 에서 "
                    "제외됨 (상관 그룹 부여 실패 의심, 확인 필요)", cid, ungrouped)
        except Exception:
            logger.exception("  client_id=%d 그룹 미부여 집계 실패", cid)

        try:
            buf = build_compliance_pdf(cid, year, month)
        except Exception:
            logger.exception(
                "  client_id=%d PDF 생성 실패 — 다음 client 진행", cid)
            failed += 1
            continue
        # 텔레그램/이메일 각각 격리 — 한 채널 실패가 다른 채널을 막지 않는다.
        # BytesIO 커서는 각 발송 함수가 자체적으로 되돌리지만(seek(0)),
        # 채널 간 순서 의존을 없애기 위해 호출 전에도 명시적으로 되돌린다.
        tg_ok = False
        try:
            buf.seek(0)
            tg_ok = send_compliance_report(cid, buf, year=year, month=month)
        except Exception:
            logger.exception("  client_id=%d 텔레그램 월간 보고서 발송 실패", cid)

        mail_ok = False
        try:
            buf.seek(0)
            mail_ok = send_compliance_report_email(cid, buf, year=year, month=month)
        except Exception:
            logger.exception("  client_id=%d 이메일 월간 보고서 발송 실패", cid)

        if tg_ok or mail_ok:
            sent += 1
        else:
            skipped += 1

    logger.info(
        "  월간 보안 보고서 결과: 발송=%d, 미설정스킵=%d, 실패=%d",
        sent, skipped, failed,
    )


def describe_trigger(trigger) -> str:
    """등록된 trigger 객체 → 사람이 읽는 한 줄 (예: "매월 1일 00:15").

    7차 중간 점검 주의-1: 기동 안내 로그가 시각을 하드코딩하고 있어,
    add_job 만 바꾸고 로그를 안 고치면 조용히 어긋났다(monthly_report 를
    00:05 → 00:15 로 옮겼을 때 실제로 발생). 로그를 **등록된 trigger 에서
    파생**시키면 드리프트가 구조적으로 불가능해진다.

    apscheduler 타입에 직접 의존하지 않고 덕 타이핑한다 — 개발 환경에는
    apscheduler 가 없고 테스트는 stub 을 쓴다.
    """
    interval = getattr(trigger, "interval", None)
    if interval is not None:                       # IntervalTrigger
        total = int(interval.total_seconds())
        if total % 3600 == 0:
            return f"{total // 3600}시간 간격"
        if total % 60 == 0:
            return f"{total // 60}분 간격"
        return f"{total}초 간격"

    fields = {f.name: str(f) for f in getattr(trigger, "fields", [])}
    if not fields:                                 # 알 수 없는 트리거 — 원문
        return str(trigger)
    hour = fields.get("hour", "*").zfill(2)
    minute = fields.get("minute", "*").zfill(2)
    day = fields.get("day", "*")
    dow = fields.get("day_of_week", "*")
    if day not in ("*", ""):
        when = f"매월 {day}일"
    elif dow not in ("*", ""):
        when = f"매주 {dow}"
    else:
        when = "매일"
    return f"{when} {hour}:{minute}"


def _job_listener(event):
    if event.exception:
        logger.error(f"작업 실패 (job_id={event.job_id}): {event.exception}")
    else:
        logger.info(f"작업 완료 (job_id={event.job_id})")


if __name__ == "__main__":
    scheduler = BlockingScheduler(timezone="Asia/Seoul")

    scheduler.add_job(
        scheduled_run,
        trigger="interval",
        hours=1,
        id="threat_collection",
        name="보안 위협 자동 수집",
        max_instances=1,
        misfire_grace_time=300,
    )

    scheduler.add_job(
        daily_summary_run,
        trigger="cron",
        hour=17, minute=0,    # 일일 요약 + 운영 보고 통합
        id="daily_summary",
        name="일일 위협 요약 (고객사별)",
        max_instances=1,
        misfire_grace_time=600,
    )

    # CTI 일일 요약(17:00) 직후 1분 뒤 — 별도 메시지로 분리 발송.
    # 두 작업은 데이터·발송 경로가 완전히 독립이며, 한쪽 실패가 다른 쪽을 막지 않는다.
    scheduler.add_job(
        scan_daily_summary_run,
        trigger="cron",
        hour=17, minute=1,
        id="scan_daily_summary",
        name="일일 스캔 요약 (고객사별)",
        max_instances=1,
        misfire_grace_time=600,
    )

    # auto_scan_08 / auto_scan_13 moved to systemd timer
    # (deploy/systemd/roa-scheduled-scan.timer) on 2026-05-14
    # Reason: Gunicorn multi-worker APScheduler unreliable for daily jobs
    # (jobs registered but never fired — scans 테이블 total=0 확인됨)
    # 함수 scheduled_scan_run() 은 보존 (scripts/run_scheduled_scan.py 가 자체 로직 사용).

    # 7차 주의-4: 원래 00:00 daily_backup(전 데이터 JSON+CSV 덤프)과 5분
    # 간격이라 e2-micro(1GB)에서 reportlab PDF 생성과 겹칠 수 있어 00:15 로
    # 옮겼다. daily_backup 은 2026-09-03 폐지됐지만, 같은 날 07:30 siem_
    # compliance_report 도 reportlab 을 쓰므로 무거운 작업 간 마진은 계속
    # 유지한다 (R-12 가 SIEM PDF 를 08:00 nmap 과 30분 떼어놓은 선례).
    scheduler.add_job(
        monthly_report_run,
        trigger="cron",
        day=1, hour=0, minute=15,
        id="monthly_report",
        name="월간 PDF 리포트 생성",
        max_instances=1,
        misfire_grace_time=600,
    )

    # R-12: 07:50 → 07:30 — 전 고객 PDF 생성(reportlab)이 08:00 systemd nmap
    # 스캔과 인접해 e2-micro(1GB) 메모리 압박이 겹치던 것을 30분 간격으로 분리.
    scheduler.add_job(
        siem_compliance_report_run,
        trigger="cron",
        day=1, hour=7, minute=30,
        id="siem_compliance_report",
        name="SIEM 월간 보안 보고서 (client별)",
        max_instances=1,
        misfire_grace_time=600,
    )

    scheduler.add_job(
        background_verify_pending_targets,
        trigger="interval",
        minutes=10,
        id="background_verify",
        name="도메인 자동 인증 (DNS TXT 폴링)",
        max_instances=1,
        misfire_grace_time=300,
    )

    scheduler.add_listener(_job_listener, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)

    # 7차 중간 점검 주의-1: 안내 문구에 시각을 적어두지 않는다. 등록된 job
    # 에서 직접 읽어 출력하므로 add_job 만 바꿔도 로그가 자동으로 따라온다
    # (이전에는 monthly_report 를 00:15 로 옮긴 뒤에도 로그가 00:05 였다).
    jobs = sorted(scheduler.get_jobs(), key=lambda j: j.id)
    logger.info("스케줄러 시작 — 등록 작업 %d개", len(jobs))
    for job in jobs:
        logger.info("  - %-22s %s  [%s]",
                    job.name, describe_trigger(job.trigger), job.id)
    logger.info("  - %-22s systemd timer 로 이전 (roa-scheduled-scan.timer)",
                "자동 포트 스캔")
    logger.info("즉시 첫 수집 실행 중...")

    # 즉시 첫 수집 실행. 일별 JSON/CSV 백업 job 은 2026-09-03 폐지 —
    # 탈퇴 고객 PII 잔존 + 읽는 코드 0곳. DB 백업은 systemd
    # roa-db-backup.timer(scripts/backup_db_to_gcs.py)가 담당한다.
    scheduled_run()

    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("스케줄러 종료")
