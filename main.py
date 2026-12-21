import json
import logging
import re
from collectors.deepdark_collector import collect_all
from collectors.typo_squatting_collector import collect_typo_squatting
from collectors.phishing_collector import (
    collect_for_clients as openphish_collect_for_clients,
    fetch_openphish_urls,
)
from collectors.hibp_collector import collect_email_breaches, collect_domain_breaches
from collectors.virustotal_collector import check_domain, check_ip
from collectors.intelx_collector import collect_identifiers as intelx_collect_identifiers, collect_client as intelx_collect_client
from collectors.nvd_collector import (
    collect_cves_for_client_software,
    collect_recent_cves as nvd_collect_recent_cves,
)
from analyzers.threat_analyzer import analyze_threat
from alerts.email_alert import send_cti_immediate_email
from alerts.telegram_alert import (
    resolve_client_channel,
    send_alert,
    send_client_alerts,
    send_daily_summary,
)
from utils.db_manager import (
    get_authorized_targets_by_customer,
    get_client_by_id,
    get_clients,
    get_high_threats,
    get_medium_threats_today,
    get_unanalyzed_high_threats,
    init_db,
    monitoring_enabled,
    save_analysis,
    save_threat,
)
from utils.kisa import cti_score_to_kisa, kisa_icon, kisa_label
from utils.log_masking import mask_target
from config import THREAT_SCORE_HIGH, MONITORED_EMAILS, MONITORED_DOMAINS

from utils.logging_setup import setup_logging
setup_logging()
logger = logging.getLogger(__name__)

# deepdarkCTI 카테고리별 DB 저장 설정: (ioc_type, threat_score)
_DEEPDARK_CATEGORIES = {
    "ransomware":           ("ransomware",      80.0),
    "telegram_infostealer": ("infostealer",     70.0),
    "telegram_threats":     ("telegram_threat", 65.0),
    "maas":                 ("maas",            75.0),
    "rat":                  ("rat",             70.0),
    "exploits":             ("exploit",         70.0),
    "markets":              ("darkweb_market",  60.0),
    "forum":                ("forum",           60.0),
    "discord":              ("discord_threat",  60.0),
    "defacement":           ("defacement",      60.0),
}

# B안 (2026-05-16): _save_deepdark_to_db / _save_cves_to_db 제거.
# 19개 deepdarkCTI 파일 전체 카탈로그 저장 (client_id NULL) 흐름을 끔.
# 자산 매칭 결과만 events 에 들어가도록 _scan_clients 의 deepdark 키워드
# 매칭 (b) 흐름만 유지. 옛 카탈로그 정리는 운영 SSH 에서 별도 SQL 실행.
# 잔존 헬퍼: _parse_line_value / _HEADER_KEYWORDS / _LIST_MARKER_RE 도
# 같이 dead code → 제거.


_RE_IP     = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
_RE_DOMAIN = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9-]*(\.[a-zA-Z]{2,})+$')


def _build_exact_pattern(keyword: str) -> re.Pattern:
    """키워드 유형에 따라 정확 매칭 정규식 패턴 반환.

    - IP    : 앞뒤에 숫자/점이 없는 완전한 IP
    - 도메인 : 앞뒤에 알파뉴메릭/하이픈/점이 없는 완전한 도메인
    - 회사명 : 앞뒤에 알파뉴메릭/밑줄이 없는 단어 단위 매칭
    """
    escaped = re.escape(keyword)
    if _RE_IP.match(keyword):
        # 192.168.1.1 → 앞뒤에 숫자나 점이 붙으면 제외
        pattern = r'(?<![0-9.])' + escaped + r'(?![0-9.])'
    elif _RE_DOMAIN.match(keyword):
        # neo-io.com → 앞에 알파뉴메릭/하이픈이 없어야 함 (점은 허용: www.neo-io.com 매칭)
        # 뒤에 알파뉴메릭/점/하이픈이 없어야 함 (neo-io.company, neo-io.com.evil 제외)
        pattern = r'(?<![a-zA-Z0-9-])' + escaped + r'(?![a-zA-Z0-9._-])'
    else:
        # 회사명 → 앞뒤에 알파뉴메릭/밑줄이 붙으면 제외 (한글·특수문자는 경계로 허용)
        pattern = r'(?<![a-zA-Z0-9_])' + escaped + r'(?![a-zA-Z0-9_])'
    return re.compile(pattern, re.IGNORECASE)


def _search_in_deepdark(all_data: dict, keyword: str) -> list[dict]:
    """이미 수집된 deepdarkCTI 데이터에서 키워드 정확 매칭 검색 (추가 HTTP 요청 없음).

    단순 부분 문자열 검색 대신 유형별 정규식으로 정확 매칭만 반환한다.
    예) 'neo-io.com' 검색 시 'neon' 또는 'neo' 단독 포함 행은 제외.
    """
    pattern = _build_exact_pattern(keyword)
    results = []
    for source_key, lines in all_data.items():
        for line in lines:
            if pattern.search(line):
                results.append({"source": source_key, "data": line})
    return results


def _deepdark_type_score(source_key: str) -> tuple[str, float]:
    """deepdark 소스 키 → (ioc_type, threat_score). 미등록 카테고리는 기본값."""
    return _DEEPDARK_CATEGORIES.get(source_key, ("threat", 55.0))


def _grade_breakdown(threats: list[dict]) -> str:
    """위협 목록 → 등급별 건수 요약 문자열 (높은 등급 우선).

    예: "심각 3건 · 경계 1건". 즉시 알림 로그가 '높음' 같은 임의 표현 대신
    실제 KISA 등급(utils.kisa 단일 소스)을 표시하도록 한다.
    """
    counts: dict[int, int] = {}
    for t in threats:
        level = cti_score_to_kisa(t.get("threat_score"))
        counts[level] = counts.get(level, 0) + 1
    return " · ".join(
        f"{kisa_label(lv)} {counts[lv]}건" for lv in sorted(counts, reverse=True))


def _risk_label(score: float) -> str:
    """점수 → 위험 등급 레이블 (아이콘 + 라벨).

    W-4 (2026-08-19): 로컬 하드코딩 임계값(관심 하한 1점)을 제거하고
    utils.kisa 단일 소스에 위임 — cti_score_to_kisa 는 Stage 12에서 관심
    하한을 20점으로 올렸는데(0~19점 = 정상) 이 함수만 옛 기준으로 남아
    같은 파일 안에 두 기준이 공존했다.
    """
    level = cti_score_to_kisa(score)
    return f"{kisa_icon(level)} {kisa_label(level)}"


def _scan_clients(all_data: dict) -> list[dict]:
    """등록된 고객사별 맞춤 위협 검색 및 즉시 알림 (텔레그램 + 이메일).

    deepdarkCTI 19개 파일 전체에서 고객사 키워드(도메인·이메일도메인·회사명)를
    검색하고, VirusTotal·HIBP 결과와 합산합니다.

    - 🔴 경계(60점) 이상: 이번 실행에서 처음 발견된(is_new) 건만 즉시 알림
      (고객사별 묶음, 텔레그램+이메일 독립 발송). 소스가 같은 위협을 매시간
      다시 반환해도 재알림하지 않는다 — 저장/SIEM 노출은 계속된다.
    - 🟠 중간 (40~70점): DB 저장 후 반환 → scheduler 일일 요약에 포함

    Returns:
        중간 위험도 위협 목록 (일일 요약용)
    """
    clients = get_clients(active_only=True)
    if not clients:
        logger.info("[6] 등록된 고객사 없음 — 고객사 스캔 건너뜀")
        return []

    logger.info("[6] 고객사 %d개 맞춤 스캔 시작 (deepdarkCTI 19개 파일 포함)...", len(clients))
    all_medium_threats: list[dict] = []   # 중간 위험도 → 일일 요약 반환용

    # ── 공용 자원: OpenPhish feed 는 한 번만 받아 고객사들에 재사용 ────────
    try:
        openphish_urls = fetch_openphish_urls()
    except Exception as e:
        logger.warning("OpenPhish 피드 수집 오류: %s", e)
        openphish_urls = []

    for client in clients:
        name         = client["company_name"]

        # ── 감시 게이트 — 활성·이메일 인증 계정만 감시.
        # 수집·저장·알림 전부 건너뛴다 (외부 API 비용도 미발생).
        if not monitoring_enabled(client):
            logger.info("  [%s] 감시 비활성 — CTI 감시 건너뜀", name)
            continue

        domain       = client.get("domain") or ""
        email_domain = client.get("email_domain") or ""
        ip_list      = client.get("ip_list") or []
        meta         = {"client_id": client["id"], "company_name": name}

        logger.info("  [%s] 스캔 중...", name)
        high_threats: list[dict] = []   # 🔴 경계 이상 → 즉시 알림

        # ① deepdarkCTI 키워드 검색 — 19개 파일 전체 대상
        #    검색 키워드: 도메인, 이메일 도메인, 회사명 + 인증된 scan_targets
        #    (2026-05-16 B안 자산 매칭 확장: mail.neo-io.com 같은 개별 자산도
        #    독립 매칭)
        scan_target_domains = {
            t["target"] for t in get_authorized_targets_by_customer(client["id"])
            if t.get("target_type") == "domain" and t.get("target")
        }
        keywords = {kw for kw in [domain, email_domain, name] if kw}
        keywords |= scan_target_domains
        seen_deepdark: set[tuple] = set()
        for kw in keywords:
            hits = _search_in_deepdark(all_data, kw)
            for hit in hits:
                dedup_key = (hit["source"], hit["data"])
                if dedup_key in seen_deepdark:
                    continue
                seen_deepdark.add(dedup_key)
                ioc_type, base_score = _deepdark_type_score(hit["source"])
                # 고객사 키워드 직접 매칭 → 최소 경계 등급(75점) 보장
                score = max(base_score, 75.0)
                value = hit["data"][:200]
                try:
                    _, is_new = save_threat(
                        source="deepdark",
                        ioc_type=ioc_type,
                        value=value,
                        threat_score=score,
                        raw_data={**hit, **meta, "matched_keyword": kw},
                        client_id=client["id"],
                    )
                    threat_item = {
                        "source": "deepdark", "type": ioc_type,
                        "value": value, "threat_score": score,
                        "client_name": name, "matched_keyword": kw,
                    }
                    if score >= THREAT_SCORE_HIGH:
                        # 재관찰(기존 위협 재조회)은 즉시 알림 제외 — 저장/SIEM
                        # 노출은 위 save_threat 가 계속 담당 (매시간 재알림 방지)
                        if is_new:
                            high_threats.append(threat_item)
                    elif score >= 40:   # N-c: 소스 간 기준 통일 (여기선 항상 75+)
                        all_medium_threats.append(threat_item)
                except Exception as e:
                    logger.warning("    deepdark 저장 오류 [%s]: %s", kw, e)
        logger.info("    deepdark 검색 — %d건 매칭", len(seen_deepdark))

        # ② IP 목록 — VirusTotal
        for ip in ip_list:
            try:
                vt_result = check_ip(ip)
                if vt_result:
                    score = vt_result["threat_score"]
                    _, is_new = save_threat(
                        "virustotal", "ip", ip, score,
                        {**vt_result, **meta}, client_id=client["id"])
                    threat_item = {
                        "source": "virustotal", "type": "ip",
                        "value": ip, "threat_score": score, "client_name": name,
                    }
                    if score >= THREAT_SCORE_HIGH:
                        if is_new:   # 재관찰은 즉시 알림 제외
                            high_threats.append(threat_item)
                    elif score >= 40:   # N-c: 타 소스와 동일 기준 (40점 미만 제외)
                        all_medium_threats.append(threat_item)
                    logger.info("    IP [%s] VirusTotal — %s", mask_target(ip), _risk_label(score))
            except Exception as e:
                logger.warning("    IP VirusTotal 오류 [%s]: %s", mask_target(ip), e)

        # ②-B CVE — 탐지 소프트웨어/버전 기반 매칭 (추후 ASM collector 연결 예정)
        detected_software: list[dict] = []
        if detected_software:
            try:
                cve_saved = collect_cves_for_client_software(
                    client_id=client["id"],
                    software_entries=detected_software,
                    min_cvss=4.0,
                    per_product_limit=10,
                )
                logger.info("    NVD CVE 매칭 — %d건 저장", cve_saved)
            except Exception as e:
                logger.warning("    NVD CVE 매칭 오류 [%s]: %s", name, e)
        else:
            logger.info("    NVD CVE 매칭 스킵 — 탐지된 소프트웨어 없음")

        # ③ 도메인 → VirusTotal
        if domain:
            try:
                result = check_domain(domain)
                if result:
                    score = result["threat_score"]
                    _, is_new = save_threat(
                        "virustotal", "domain", domain, score,
                        {**result, **meta}, client_id=client["id"])
                    threat_item = {
                        "source": "virustotal", "type": "domain",
                        "value": domain, "threat_score": score, "client_name": name,
                    }
                    if score >= THREAT_SCORE_HIGH:
                        if is_new:   # 재관찰은 즉시 알림 제외
                            high_threats.append(threat_item)
                    elif score >= 40:   # N-c: 타 소스와 동일 기준
                        all_medium_threats.append(threat_item)
                    logger.info("    도메인 [%s] VirusTotal — %s", mask_target(domain), _risk_label(score))
            except Exception as e:
                logger.warning("    도메인 VirusTotal 오류 [%s]: %s", mask_target(domain), e)

        # ④ IntelX 다크웹 검색 (도메인·이메일도메인·회사명)
        try:
            intelx_records = intelx_collect_client(
                company_name=name,
                domain=domain,
                email=email_domain,
                max_results=30,
                client_id=client["id"],
            )
            logger.info("    IntelX 다크웹 검색 — %d건", len(intelx_records))
            for rec in intelx_records:
                score = rec.get("threat_score", 30.0)
                value = (rec.get("name") or rec.get("subject") or rec.get("systemid") or "unknown")[:200]
                threat_item = {
                    "source": "intelx",
                    "type": rec.get("bucket", "darkweb_intel"),
                    "value": value,
                    "threat_score": score,
                    "client_name": name,
                    "matched_keyword": rec.get("matched_keyword", ""),
                }
                if score >= THREAT_SCORE_HIGH:
                    # is_new 는 intelx_collector.save_results 가 저장 시점에 부여
                    # — 재관찰(기존 위협)은 즉시 알림 제외
                    if rec.get("is_new"):
                        high_threats.append(threat_item)
                elif score >= 40:
                    all_medium_threats.append(threat_item)
        except Exception as e:
            logger.warning("    IntelX 오류 [%s]: %s", name, e)

        # ⑤ 이메일 도메인 → HIBP
        if email_domain:
            try:
                hibp_results = collect_domain_breaches([email_domain], client_id=client["id"])
                logger.info("    이메일 도메인 [%s] HIBP 유출 %d건", mask_target(email_domain), len(hibp_results))
                for r in hibp_results:
                    score = r.get("threat_score", 0)
                    threat_item = {
                        "source": "hibp", "type": "email_breach",
                        "value": email_domain, "threat_score": score, "client_name": name,
                    }
                    if score >= THREAT_SCORE_HIGH:
                        # is_new 는 hibp_collector 가 저장 시점에 부여 —
                        # 재관찰(기존 위협)은 즉시 알림 제외
                        if r.get("is_new"):
                            high_threats.append(threat_item)
                    elif score >= 40:
                        all_medium_threats.append(threat_item)
            except Exception as e:
                logger.warning("    이메일 도메인 HIBP 오류 [%s]: %s", mask_target(email_domain), e)

        # ⑥ OpenPhish 피싱 URL — 고객사 모니터링 도메인/IP 와 관련된 URL 만 매칭·저장
        if openphish_urls:
            try:
                phishing_saved = openphish_collect_for_clients(
                    [client], urls=openphish_urls, verify_with_vt=False,
                )
                for rec in phishing_saved.get(client["id"], []) or []:
                    threat_item = {
                        "source": "openphish", "type": "phishing",
                        "value": rec["url"], "threat_score": rec["threat_score"],
                        "client_name": name, "matched_keyword": rec.get("matched_keyword"),
                    }
                    if rec["threat_score"] >= THREAT_SCORE_HIGH:
                        # is_new 는 phishing_collector 가 저장 시점에 부여 —
                        # 재관찰(기존 위협)은 즉시 알림 제외
                        if rec.get("is_new"):
                            high_threats.append(threat_item)
                    elif rec["threat_score"] >= 40:
                        all_medium_threats.append(threat_item)
            except Exception as e:
                logger.warning("    OpenPhish 매칭 오류 [%s]: %s", name, e)

        # ⑥-2 타이포 스쿼팅 (유사 도메인 사칭 탐지)
        # collect_typo_squatting 은 신규(is_new) 건만 반환 — 재관찰 재알림 없음
        if domain:
            try:
                typo_results = collect_typo_squatting(domain, client_id=client["id"])
                for rec in typo_results:
                    threat_item = {
                        "source": "typo_squatting", "type": "phishing_domain",
                        "value": rec["value"], "threat_score": rec["threat_score"],
                        "client_name": name, "matched_keyword": domain,
                    }
                    if rec["threat_score"] >= THREAT_SCORE_HIGH:
                        high_threats.append(threat_item)
                    elif rec["threat_score"] >= 40:
                        all_medium_threats.append(threat_item)
            except Exception as e:
                logger.warning("    타이포 스쿼팅 오류 [%s]: %s", name, e)

        # ⑦ 🔴 신규 경계 이상 발견 시 — 해당 고객사 텔레그램 + 이메일 즉시 알림
        #    (운영자 채널 X). 두 채널은 독립 — 한쪽 실패/미설정이 다른 쪽을
        #    막지 않는다. high_threats 는 이번 실행에서 처음 발견된(is_new)
        #    위협만 담으므로 같은 위협의 매시간 반복 알림이 발생하지 않는다.
        if high_threats:
            logger.info("  [%s] 🔴 신규 %s — 즉시 알림 발송",
                        name, _grade_breakdown(high_threats))
            client_ch = resolve_client_channel(client["id"])
            if client_ch is None:
                logger.info("  [%s] 텔레그램 미설정 — 텔레그램 즉시 알림 건너뜀 "
                            "(이메일은 별도 시도)", name)
            else:
                try:
                    send_client_alerts(high_threats, client_name=name, channels=[client_ch])
                except Exception as e:
                    logger.error("  [%s] 텔레그램 즉시 알림 발송 오류: %s", name, e)
            try:
                send_cti_immediate_email(client["id"], high_threats, client_name=name)
            except Exception:
                logger.exception("  [%s] 이메일 즉시 알림 발송 오류", name)
        else:
            logger.info("  [%s] 신규 경계 이상 위협 없음", name)

    logger.info("[6] 고객사 스캔 완료 — 중간 위험도 %d건 (일일 요약 예약)", len(all_medium_threats))
    return all_medium_threats


def run():
    logger.info("=== 보안 위협 수집 시작 ===")

    # DB 초기화
    init_db()

    # [0] 활성 고객사 확인 — 0개면 수집 스킵
    active_clients = get_clients(active_only=True)
    if not active_clients:
        logger.info("등록된 기업 없음, 수집 스킵")
        logger.info("=== 수집 종료 ===")
        return

    # [1] deepdarkCTI 전체 수집
    logger.info("[1] deepdarkCTI 전체 데이터 수집 중...")
    all_data = collect_all()

    # [2] B안 (2026-05-16): 전수 카탈로그 저장 비활성화.
    #     자산 매칭 결과만 events 에 들어가도록 _scan_clients 의 (b) 흐름만 유지.
    logger.info("[2] deepdarkCTI 전수 카탈로그 저장 — 비활성화 (자산 매칭만)")

    # [3] B안: CVE 전수 저장도 비활성화. cve_cache 와 능동 스캔 매칭으로 대체.
    logger.info("[3] deepdarkCTI CVE 전수 저장 — 비활성화 (능동 스캔 cve_cache 사용)")

    # [3.5] NVD CVE 수집 - 고객사 프로필 매칭 구현 전까지 비활성화
    # logger.info("[3.5] NVD 최근 CVE 수집 중...")

    # [4] OpenPhish 는 고객사 도메인과 매칭되는 URL 만 저장하므로 _scan_clients 에서 처리
    logger.info("[4] OpenPhish 피싱 URL 은 고객사 매칭 단계에서 수집·저장됩니다.")

    # [5] IntelX 다크웹 식별자 검색 (MONITORED_DOMAINS + MONITORED_EMAILS)
    # IntelX는 이메일/도메인/IP 같은 식별자만 검색 가능합니다.
    intelx_identifiers = list({*MONITORED_DOMAINS, *MONITORED_EMAILS})
    if intelx_identifiers:
        logger.info("[5] IntelX 다크웹 식별자 검색 중... (%d개)", len(intelx_identifiers))
        try:
            intelx_records = intelx_collect_identifiers(intelx_identifiers, max_results=50)
            logger.info("→ IntelX 검색 결과 %d건 저장 완료", len(intelx_records))
        except Exception as e:
            logger.error("IntelX 수집 오류: %s", e)
    else:
        logger.info("[5] MONITORED_DOMAINS/MONITORED_EMAILS 미설정 — IntelX 수집 건너뜀")

    # [6] HIBP 이메일/도메인 유출 확인
    if MONITORED_EMAILS:
        logger.info("[6] HIBP 이메일 유출 확인 중... (%d개)", len(MONITORED_EMAILS))
        email_results = collect_email_breaches(MONITORED_EMAILS)
        logger.info(f"→ 유출 이메일 {len(email_results)}개 저장 완료")
    else:
        logger.info("[6] MONITORED_EMAILS 미설정 — HIBP 이메일 수집 건너뜀")

    if MONITORED_DOMAINS:
        logger.info("[6] HIBP 도메인 유출 확인 중... (%d개)", len(MONITORED_DOMAINS))
        domain_results = collect_domain_breaches(MONITORED_DOMAINS)
        logger.info(f"→ 유출 도메인 {len(domain_results)}개 저장 완료")
    else:
        logger.info("[6] MONITORED_DOMAINS 미설정 — HIBP 도메인 수집 건너뜀")

    # [7] 고객사 맞춤 위협 검색 (deepdarkCTI + VirusTotal + HIBP + IntelX)
    # N-c: 반환값은 미사용 (일일 요약은 DB 조회 기반) — dead 할당 제거
    _scan_clients(all_data)

    # [8] 미분석 경계 이상 항목 Claude 분석 → 즉시 알림
    logger.info("[8] 미분석 위협 분석 중 (경계 이상)...")
    unanalyzed = get_unanalyzed_high_threats(min_score=THREAT_SCORE_HIGH)
    logger.info("→ 미분석 항목: %d건", len(unanalyzed))

    if not unanalyzed:
        all_count  = len(get_high_threats(min_score=0))
        high_count = len(get_high_threats(min_score=THREAT_SCORE_HIGH))
        logger.info(
            "  (전체 위협 %d건 중 점수≥%d: %d건 — 이미 전부 분석됐거나 수집 데이터 없음)",
            all_count, THREAT_SCORE_HIGH, high_count,
        )

    for threat in unanalyzed[:3]:  # 최대 3개 분석 (API 비용 절약)
        threat_id   = threat[0]

        # 고객사 스캔에서 발견된 위협만 분석/알림 (raw_data에 client_id 포함)
        # 전체 deepdarkCTI 수집 데이터는 DB 저장만 하고 알림 미발송
        try:
            raw = json.loads(threat[5]) if threat[5] else {}
        except Exception:
            raw = {}
        if "client_id" not in raw:
            logger.info("  건너뜀 (고객사 비관련) — id=%s source=%s", threat_id, threat[1])
            continue

        threat_dict = {
            "source":       threat[1],
            "type":         threat[2],
            "value":        threat[3],
            "threat_score": threat[4],
        }
        # 감시 게이트 — 비활성 계정의 잔존 위협은 Claude 분석(비용)도 생략
        owner = get_client_by_id(raw.get("client_id")) if raw.get("client_id") else None
        if not monitoring_enabled(owner):
            logger.info("  분석 스킵 (감시 비활성) — id=%s", threat_id)
            continue
        # value 는 이메일/도메인/IP 인 경우가 많다 — 마스킹 (CLAUDE.md 로그 정책, C-3)
        logger.info("  분석 시작 — id=%s value=%s", threat_id,
                    mask_target(str(threat_dict["value"])[:200]))
        try:
            analysis = analyze_threat(threat_dict)
            if analysis is None:
                logger.warning("  분석 실패 (API 오류 또는 점수 미달) — id=%s", threat_id)
                continue

            recommendation = "\n".join(analysis.get("action", []))
            save_analysis(threat_id, analysis["summary"], recommendation)

            # W-3 (2026-08-19): 분석 결과의 별도 알림 발송 제거 — 위협 발견
            # 사실은 ⑦ 즉시 알림(텔레그램+이메일)이 이미 전달했고, 상세 분석
            # (요약·조치방안)은 대시보드 위협 목록(analysis LEFT JOIN)에서
            # 확인한다. 텔레그램 전용이던 후속 알림은 채널 비대칭 + 중복 알림.
            logger.info("  완료 — id=%s 위험도=%s (분석 저장, 상세는 대시보드)",
                        threat_id, analysis.get("risk_level"))
        except Exception as e:
            logger.error("  분석/알림 오류: %s", e, exc_info=True)

    # 일별 JSON/CSV 백업 호출은 2026-09-03 제거됐다 — 탈퇴 고객 PII 가
    # 파일에 남고(client_id 가 없어 선별 삭제 불가) 읽는 코드도 0곳이었다.
    # DB 백업은 systemd roa-db-backup.timer(scripts/backup_db_to_gcs.py).
    logger.info("=== 수집 완료! ===")


if __name__ == "__main__":
    run()
