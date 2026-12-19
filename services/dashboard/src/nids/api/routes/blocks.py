import logging
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.exc import SQLAlchemyError

from nids.api.auth import require_api_key, writes_enabled
from nids.blocking import BlockPolicy
from nids.config import get_redirect_settings
from nids.db.blocks import BlockRepository
from nids.db.models import BlockModel, iso_utc
from nids.db.repository import EventRepository

logger = logging.getLogger("nids.api")
router = APIRouter(prefix="/api/blocks", tags=["Blocks"])


@contextmanager
def block_db_operation():
    try:
        yield
    except SQLAlchemyError as exc:
        logger.error("Không truy cập được CSDL lượt chặn: %s", exc)
        raise HTTPException(503, "CSDL lượt chặn chưa sẵn sàng, vui lòng thử lại") from exc


class BlockRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: int = Field(gt=0, strict=True)
    ttl_minutes: int = Field(default=10, strict=True)
    reason: str = Field(default="", strict=True, max_length=500)

    @field_validator("ttl_minutes")
    @classmethod
    def validate_ttl(cls, minutes: int) -> int:
        if minutes not in (5, 10, 30, 60):
            raise ValueError("Thời hạn chặn phải là 5, 10, 30 hoặc 60 phút")
        return minutes


def block_dict(row: BlockModel) -> dict:
    return {
        "id": row.id, "ip": row.ip, "alert_id": row.alert_id,
        "source_type": row.source_type, "attack_type": row.attack_type,
        "request_source": row.request_source, "reason": row.reason, "status": row.status,
        "requested_at": iso_utc(row.requested_at), "expires_at": iso_utc(row.expires_at),
        "applied_at": iso_utc(row.applied_at), "removed_at": iso_utc(row.removed_at),
        "remove_requested_at": iso_utc(row.remove_requested_at),
        "last_error": row.last_error,
        "updated_at": iso_utc(row.updated_at or row.removed_at or row.remove_requested_at or row.applied_at or row.requested_at),
    }


@router.post("/", dependencies=[Depends(require_api_key)])
def request_block(request: BlockRequest):
    with block_db_operation():
        alert = EventRepository.get_event(request.alert_id)
    if alert is None:
        raise HTTPException(404, "Không tìm thấy cảnh báo")
    try:
        ip = BlockPolicy(get_redirect_settings().allowlist).validate(alert.src_ip)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    with block_db_operation():
        block = BlockRepository.request(alert, ip, ttl_seconds=request.ttl_minutes * 60, reason=request.reason)
    logger.info("Yêu cầu chặn IP %s từ cảnh báo #%d, lượt #%d", ip, alert.id, block.id)
    return block_dict(block)


@router.get("/")
def list_blocks(ip: str | None = None, active: bool | None = None,
                limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0)):
    with block_db_operation():
        return [block_dict(block) for block in BlockRepository.list(ip=ip, active=active, limit=limit, offset=offset)]

@router.get("/config")
def block_config():
    return {"write_enabled": writes_enabled()}

@router.get("/{block_id}")
def get_block(block_id: int):
    with block_db_operation():
        block = BlockRepository.get(block_id)
    if block is None:
        raise HTTPException(404, "Không tìm thấy lượt chặn")
    return block_dict(block)


@router.post("/{block_id}/remove", dependencies=[Depends(require_api_key)])
def request_remove(block_id: int):
    with block_db_operation():
        block = BlockRepository.request_remove(block_id)
    if block is None:
        raise HTTPException(404, "Không tìm thấy lượt chặn")
    return block_dict(block)
