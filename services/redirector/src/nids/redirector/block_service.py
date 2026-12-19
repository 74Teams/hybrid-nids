"""Thực thi các yêu cầu chặn IP từ CSDL trên firewall của victim."""

import logging

from nids.blocking import BlockPolicy
from nids.db.blocks import BlockRepository
from nids.db.models import BlockModel, utc_now
from nids.redirector.firewall import BlockFirewall, FirewallError

logger = logging.getLogger("nids.redirector")


class BlockService:
    def __init__(self, firewall: BlockFirewall, policy: BlockPolicy):
        self.firewall = firewall
        self.policy = policy

    def run_once(self) -> None:
        try:
            blocks = BlockRepository.open_blocks()
        except Exception as exc:
            logger.error("Không đọc được yêu cầu chặn IP: %s", exc)
            return
        for block in blocks:
            try:
                self._process(block)
            except Exception as exc:
                logger.error("Không xử lý được lượt chặn #%d: %s", block.id, exc)

    def _process(self, block: BlockModel) -> None:
        try:
            ip = self.policy.validate(block.ip)
        except ValueError as exc:
            BlockRepository.update(block.id, status="cancelled", last_error=str(exc), open_ip=None, removed_at=utc_now())
            return
        except PermissionError as exc:
            self._remove(block, "cancelled", str(exc))
            return
        if block.remove_requested_at is not None:
            self._remove(block, "removed")
            return
        if block.expires_at <= utc_now():
            self._remove(block, "expired")
            return
        try:
            self.firewall.add(ip)
        except FirewallError as exc:
            logger.error("Không áp dụng được DROP cho %s: %s", ip, exc)
            BlockRepository.update(block.id, status="apply_error", last_error=str(exc))
            return
        if block.status != "active":
            BlockRepository.update(block.id, status="active", applied_at=block.applied_at or utc_now(), last_error=None)
            logger.info("Đã chặn IP %s (lượt #%d)", ip, block.id)

    def _remove(self, block: BlockModel, status: str, reason: str | None = None) -> None:
        try:
            self.firewall.remove(block.ip)
        except FirewallError as exc:
            logger.error("Không gỡ được DROP cho %s: %s", block.ip, exc)
            BlockRepository.update(block.id, status="remove_error", last_error=str(exc))
            return
        BlockRepository.update(block.id, status=status, removed_at=utc_now(), open_ip=None, last_error=reason)
        logger.info("Đã gỡ chặn IP %s (lượt #%d)", block.ip, block.id)
