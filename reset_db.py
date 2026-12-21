"""DB 초기화 스크립트 (개발용).

threats, analysis 테이블 데이터만 삭제합니다. clients 테이블은 유지됩니다.

4차 주의-7: raw 연결(FK OFF) → db_manager._connect()(FK ON +
busy_timeout) 교체. FK ON 이라 analysis 는 threats CASCADE 로도 정리되지만
명시 삭제를 유지한다 (의도 가독성). events 의 CTI threat_id 참조는 FK 가
아닌 raw_data JSON 필드라 본 스크립트 범위 밖 — dangling 참조는 self-heal
조회에서 miss 로 처리될 뿐 무해하다.
"""
import logging

from utils.db_manager import _connect, init_db

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def reset_db() -> None:
    """threats/analysis 데이터 삭제 — clients 유지. 테이블 없으면 먼저 생성."""
    init_db()

    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM analysis")
        cursor.execute("DELETE FROM threats")
        cursor.execute(
            "DELETE FROM sqlite_sequence WHERE name IN ('threats', 'analysis')")
        conn.commit()
        logger.info("threats, analysis 테이블 초기화 완료 (clients 유지)")
    finally:
        conn.close()


if __name__ == "__main__":
    answer = input(
        "threats, analysis 데이터가 삭제됩니다. 계속하시겠습니까? (yes/no): "
    ).strip().lower()
    if answer == "yes":
        reset_db()
    else:
        logger.info("취소되었습니다.")
