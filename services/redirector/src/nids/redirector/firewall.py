"""Bọc lệnh iptables cho các chain REDIRECT và DROP của NIDS.

Chỉ nhận IPv4 hợp lệ và luôn gọi iptables với argv dựng sẵn (không qua shell), vì `src_ip` đến từ gói tin của attacker.
"""
import ipaddress
import logging
import subprocess
from typing import Callable, Dict, List, Optional

logger = logging.getLogger("nids.redirector")

CHAIN = "NIDS_REDIRECT"
RUN_TIMEOUT = 5   # giây; iptables treo không được chặn vòng lặp


class FirewallError(Exception):
    """Không chạy được lệnh iptables (thiếu binary, thiếu quyền, quá thời gian hoặc lệnh trả mã lỗi)."""


Runner = Callable[[List[str]], "subprocess.CompletedProcess"]


def default_runner(argv: List[str]) -> "subprocess.CompletedProcess":
    return subprocess.run(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT, shell=False)


def normalize_ip(ip: str) -> str:
    """Trả IPv4 chuẩn hoá hoặc ném `FirewallError`; chuỗi có dấu cách, `;`, xuống dòng hay IPv6 đều bị từ chối."""
    try:
        address = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        raise FirewallError(f"IP không hợp lệ: {ip!r}")
    if address.version != 4:
        raise FirewallError(f"Chỉ hỗ trợ IPv4: {ip!r}")
    return str(address)


class IptablesRunner:
    def __init__(self, table: str, runner: Optional[Runner] = None):
        self.table = table
        self._runner = runner or default_runner

    def _run(self, args: List[str], check: bool = True) -> int:
        """Chạy iptables với bảng đã cấu hình; trả về mã thoát. `check=False` cho phép mã khác 0 (lệnh kiểm tra `-C`, `-S`)."""
        argv = ["iptables", "-w", "-t", self.table, *args]
        try:
            result = self._runner(argv)
        except (OSError, subprocess.SubprocessError) as e:
            raise FirewallError(f"Không chạy được {' '.join(argv)}: {e}")
        if check and result.returncode != 0:
            raise FirewallError(f"{' '.join(argv)} trả mã {result.returncode}: {(result.stderr or '').strip()}")
        return result.returncode

    def check_available(self) -> None:
        """Ném FirewallError nếu iptables không dùng được."""
        self._run(["-S"])


class IptablesFirewall(IptablesRunner):
    def __init__(self, ports: Dict[int, int], runner: Optional[Runner] = None, chain: str = CHAIN):
        super().__init__("nat", runner)
        self.ports = dict(ports)
        self.chain = chain

    def _rule(self, ip: str, src_port: int) -> List[str]:
        return ["-s", ip, "-p", "tcp", "--dport", str(src_port), "-j", "REDIRECT", "--to-ports", str(self.ports[src_port])]

    def ensure_setup(self) -> None:
        """Tạo chain và jump PREROUTING → chain nếu thiếu; gọi nhiều lần vẫn an toàn."""
        if self._run(["-S", self.chain], check=False) != 0:
            self._run(["-N", self.chain])
        if self._run(["-C", "PREROUTING", "-j", self.chain], check=False) != 0:
            self._run(["-I", "PREROUTING", "1", "-j", self.chain])

    def add(self, ip: str) -> None:
        """Thêm rule chuyển hướng cho `ip` (bỏ qua rule đã có)."""
        ip = normalize_ip(ip)
        for port in self.ports:
            rule = self._rule(ip, port)
            if self._run(["-C", self.chain, *rule], check=False) != 0:
                self._run(["-A", self.chain, *rule])

    def remove(self, ip: str) -> None:
        """Gỡ rule của `ip` (bỏ qua rule không còn)."""
        ip = normalize_ip(ip)
        for port in self.ports:
            rule = self._rule(ip, port)
            if self._run(["-C", self.chain, *rule], check=False) == 0:
                self._run(["-D", self.chain, *rule])

    def flush(self) -> None:
        """Xoá mọi rule trong chain (chain và jump giữ nguyên); chain chưa có thì không làm gì."""
        if self._run(["-S", self.chain], check=False) == 0:
            self._run(["-F", self.chain])


BLOCK_CHAIN = "NIDS_BLOCK"


class BlockFirewall(IptablesRunner):
    """Chặn mọi gói IPv4 vào namespace victim qua chain filter riêng."""

    def __init__(self, runner: Optional[Runner] = None):
        super().__init__("filter", runner)

    def ensure_setup(self) -> None:
        self.check_available()
        if not self._exists(["-S", BLOCK_CHAIN]):
            self._run(["-N", BLOCK_CHAIN])
        if not self._exists(["-C", "INPUT", "-j", BLOCK_CHAIN]):
            self._run(["-I", "INPUT", "1", "-j", BLOCK_CHAIN])

    def add(self, ip: str) -> None:
        ip = normalize_ip(ip)
        self.ensure_setup()
        rule = ["-s", ip, "-j", "DROP"]
        if not self._exists(["-C", BLOCK_CHAIN, *rule]):
            self._run(["-A", BLOCK_CHAIN, *rule])
        self._run(["-C", BLOCK_CHAIN, *rule])

    def remove(self, ip: str) -> None:
        ip = normalize_ip(ip)
        self.check_available()
        if not self._exists(["-S", BLOCK_CHAIN]):
            return
        rule = ["-s", ip, "-j", "DROP"]
        while self._exists(["-C", BLOCK_CHAIN, *rule]):
            self._run(["-D", BLOCK_CHAIN, *rule])

    def _exists(self, args: List[str]) -> bool:
        code = self._run(args, check=False)
        if code not in (0, 1):
            raise FirewallError(f"Không kiểm tra được iptables {args}: mã {code}")
        return code == 0
