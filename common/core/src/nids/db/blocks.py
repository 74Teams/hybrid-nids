"""Lưu yêu cầu và kết quả chặn IP, độc lập với vòng đời cảnh báo."""

from datetime import timedelta
from typing import Any, List, Optional

from sqlalchemy.exc import IntegrityError

from nids.db.models import BlockModel, EventModel, utc_now


class BlockRepository:
    @staticmethod
    def request(alert: EventModel, ip: str, ttl_seconds: int = 600) -> BlockModel:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            existing = session.query(BlockModel).filter_by(open_ip=ip).first()
            if existing is not None:
                return existing
            now = utc_now()
            block = BlockModel(
                ip=ip, open_ip=ip, alert_id=alert.id, source_type=alert.source_type or "RULE_ENGINE",
                attack_type=alert.attack_type, reason=f"Chặn thủ công từ cảnh báo #{alert.id}: {alert.summary}",
                requested_at=now, expires_at=now + timedelta(seconds=ttl_seconds), status="pending",
            )
            session.add(block)
            try:
                session.commit()
            except IntegrityError:
                # API khác có thể đã ghi yêu cầu cho IP này trong lúc chờ giao dịch.
                session.rollback()
                existing = session.query(BlockModel).filter_by(open_ip=ip).first()
                if existing is not None:
                    return existing
                raise
            session.refresh(block)
            return block

    @staticmethod
    def get(block_id: int) -> Optional[BlockModel]:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            return session.get(BlockModel, block_id)

    @staticmethod
    def list(ip: Optional[str] = None, limit: int = 200) -> List[BlockModel]:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            query = session.query(BlockModel)
            if ip is not None:
                query = query.filter_by(ip=ip)
            return query.order_by(BlockModel.id.desc()).limit(limit).all()

    @staticmethod
    def open_blocks() -> List[BlockModel]:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            return session.query(BlockModel).filter(BlockModel.open_ip.is_not(None)).order_by(BlockModel.id).all()

    @staticmethod
    def update(block_id: int, **values: Any) -> None:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            row = session.get(BlockModel, block_id)
            for key, value in values.items():
                setattr(row, key, value)
            session.commit()
