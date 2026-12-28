"""Lưu yêu cầu và kết quả chặn IP, độc lập với vòng đời cảnh báo."""

from datetime import timedelta
from typing import Any, List, Optional

from sqlalchemy import case
from sqlalchemy.exc import IntegrityError

from nids.db.models import BlockModel, EventModel, utc_now


class BlockRepository:
    @staticmethod
    def request(alert: EventModel, ip: str, ttl_seconds: int = 600, reason: str = "") -> BlockModel:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            existing = session.query(BlockModel).filter_by(open_ip=ip).first()
            if existing is not None:
                return existing
            now = utc_now()
            alert_reason = f"Chặn thủ công từ cảnh báo #{alert.id}: {alert.summary}"
            if reason.strip():
                alert_reason += f" – {reason.strip()}"
            block = BlockModel(
                ip=ip, open_ip=ip, alert_id=alert.id, source_type=alert.source_type or "RULE_ENGINE",
                attack_type=alert.attack_type, reason=alert_reason,
                requested_at=now, expires_at=now + timedelta(seconds=ttl_seconds), status="pending", updated_at=now,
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
    def list(ip: Optional[str] = None, limit: int = 200, active: Optional[bool] = None, offset: int = 0) -> List[BlockModel]:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            query = session.query(BlockModel)
            if ip is not None:
                query = query.filter_by(ip=ip)
            if active is not None:
                query = query.filter(BlockModel.open_ip.is_not(None) if active else BlockModel.open_ip.is_(None))
            return query.order_by(BlockModel.id.desc()).offset(offset).limit(limit).all()

    @staticmethod
    def request_remove(block_id: int) -> Optional[BlockModel]:
        """Ghi nhận yêu cầu gỡ một lần, giữ nguyên lịch sử và kết quả gỡ lỗi."""
        from nids.db import SessionLocal
        with SessionLocal() as session:
            now = utc_now()
            session.query(BlockModel).filter(
                BlockModel.id == block_id, BlockModel.open_ip.is_not(None),
                BlockModel.remove_requested_at.is_(None),
            ).update({
                BlockModel.remove_requested_at: now,
                BlockModel.updated_at: now,
                BlockModel.status: case(
                    (BlockModel.status == "remove_error", "remove_error"), else_="remove_pending"
                ),
            }, synchronize_session=False)
            session.commit()
            return session.get(BlockModel, block_id)

    @staticmethod
    def open_blocks() -> List[BlockModel]:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            return session.query(BlockModel).filter(BlockModel.open_ip.is_not(None)).order_by(BlockModel.id).all()

    @staticmethod
    def update(block_id: int, **values: Any) -> None:
        from nids.db import SessionLocal
        with SessionLocal() as session:
            values.setdefault("updated_at", utc_now())
            if values.get("status") in ("active", "apply_error", "pending"):
                # API có thể yêu cầu gỡ trong lúc redirector đang áp dụng DROP.
                # Giữ trạng thái chờ gỡ, nhưng vẫn ghi kết quả của lần áp dụng.
                values["status"] = case(
                    (BlockModel.remove_requested_at.is_not(None), "remove_pending"),
                    else_=values["status"],
                )
            session.query(BlockModel).filter(
                BlockModel.id == block_id, BlockModel.open_ip.is_not(None),
            ).update(values, synchronize_session=False)
            session.commit()
