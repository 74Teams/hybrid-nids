"""Chính sách IPv4 dùng chung cho API và redirector."""

import ipaddress
from typing import Sequence

from nids.config import DEFAULT_REDIRECT_ALLOWLIST


class BlockPolicy:
    def __init__(self, allowlist: Sequence[str]):
        self.networks = [ipaddress.ip_network(entry, strict=False)
                         for entry in DEFAULT_REDIRECT_ALLOWLIST + list(allowlist)]

    def validate(self, ip: str) -> str:
        """Chuẩn hoá IPv4 và từ chối IP thuộc allowlist hoặc không thể là IP nguồn unicast."""
        try:
            address = ipaddress.IPv4Address(ip)
        except (TypeError, ValueError):
            raise ValueError("IP nguồn không phải IPv4 hợp lệ") from None
        if address.is_unspecified or address.is_multicast or address == ipaddress.IPv4Address("255.255.255.255"):
            raise ValueError("IP nguồn không phải IPv4 unicast hợp lệ")
        if any(address in network for network in self.networks):
            raise PermissionError("IP nguồn nằm trong allowlist hạ tầng")
        return str(address)
