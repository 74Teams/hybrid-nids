import os
import secrets
from typing import Optional

from fastapi import Header, HTTPException

API_KEY_ENV = "NIDS_API_KEY"


def writes_enabled() -> bool:
    return bool(os.environ.get(API_KEY_ENV))


def require_api_key(x_api_key: Optional[str] = Header(None)) -> None:
    """Các thao tác quản trị cần header X-API-Key khớp biến môi trường NIDS_API_KEY."""
    expected = os.environ.get(API_KEY_ENV)
    if not expected:
        raise HTTPException(503, f"Chưa đặt biến môi trường {API_KEY_ENV} nên thao tác quản trị đang bị khoá")
    if not x_api_key or not secrets.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(401, "Sai hoặc thiếu API key (header X-API-Key)")
