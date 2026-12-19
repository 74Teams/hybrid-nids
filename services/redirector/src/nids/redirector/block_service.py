"""Thực thi các yêu cầu chặn IP từ CSDL trên firewall của victim."""

import logging

from nids.blocking import BlockPolicy
from nids.db.blocks import BlockRepository
from nids.db.models import BlockModel, utc_now
from nids.redirector.firewall import BlockFirewall, FirewallError, normalize_ip

logger = logging.getLogger("nids.redirector")


class BlockService:
    def __init__(self, firewall: BlockFirewall, policy: BlockPolicy):
        self.firewall = firewall
        self.policy = policy

    def start(self) -> None:
        """Kiểm tra quyền truy cập filter; chu kỳ đầu sẽ khôi phục các lượt còn hạn."""
        self.firewall.check_available()

    def run_once(self) -> None:
        self._sync(stopping=False)

    def stop(self) -> None:
        """Dọn chain DROP, giữ yêu cầu còn hạn để áp dụng lại ở lần khởi động sau."""
        try:
            self.firewall.flush()
        except FirewallError as exc:
            logger.error("Không dọn được chain DROP khi dừng: %s", exc)
        self._sync(stopping=True)

    def _sync(self, stopping: bool) -> None:
        try:
            blocks = BlockRepository.open_blocks()
        except Exception as exc:
            logger.error("Không đọc được yêu cầu chặn IP: %s", exc)
            return
        try:
            self.firewall.prune(set() if stopping else {block.ip for block in blocks})
        except FirewallError as exc:
            logger.error("Không đối soát được chain DROP: %s", exc)
        for block in blocks:
            try:
                self._process(block, stopping)
            except Exception as exc:
                logger.error("Không xử lý được lượt chặn #%d: %s", block.id, exc)

    def _process(self, block: BlockModel, stopping: bool) -> None:
        try:
            ip = self.policy.validate(block.ip)
        except ValueError as exc:
            try:
                normalize_ip(block.ip)
            except FirewallError:
                self._complete(block, "cancelled", str(exc))
            else:
                self._remove(block, "cancelled", str(exc))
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
        if stopping:
            self._remove(block, "pending")
            return
        try:
            self.firewall.add(ip)
        except FirewallError as exc:
            logger.error("Không áp dụng được DROP cho %s: %s", ip, exc)
            BlockRepository.update(block.id, status="apply_error", last_error=str(exc), updated_at=utc_now())
            return
        now = utc_now()
        BlockRepository.update(block.id, status="active", applied_at=block.applied_at or now, last_error=None, updated_at=now)
        if block.status != "active":
            logger.info("Đã chặn IP %s (lượt #%d)", ip, block.id)

    def _remove(self, block: BlockModel, status: str, reason: str | None = None) -> None:
        try:
            self.firewall.remove(block.ip)
        except FirewallError as exc:
            logger.error("Không gỡ được DROP cho %s: %s", block.ip, exc)
            BlockRepository.update(block.id, status="remove_error", last_error=str(exc), updated_at=utc_now())
            return
        if status == "pending":
            BlockRepository.update(block.id, status=status, last_error=None, updated_at=utc_now())
        else:
            self._complete(block, status, reason)
        logger.info("Đã gỡ chặn IP %s (lượt #%d)", block.ip, block.id)

    def _complete(self, block: BlockModel, status: str, reason: str | None) -> None:
        now = utc_now()
        BlockRepository.update(block.id, status=status, removed_at=now, open_ip=None, last_error=reason, updated_at=now)
