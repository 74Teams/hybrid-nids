"""Bọc lệnh iptables cho các chain REDIRECT và DROP của NIDS.

Chỉ nhận IPv4 hợp lệ và luôn gọi iptables với argv dựng sẵn (không qua shell), vì `src_ip` đến từ gói tin của attacker.
"""
import ipaddress
import logging
import shlex
import subprocess
from typing import Callable, Dict, List, Optional, Set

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

    def _execute(self, args: List[str], check: bool = True) -> subprocess.CompletedProcess:
        argv = ["iptables", "-w", "-t", self.table, *args]
        try:
            result = self._runner(argv)
        except (OSError, subprocess.SubprocessError) as e:
            raise FirewallError(f"Không chạy được {' '.join(argv)}: {e}")
        if check and result.returncode != 0:
            raise FirewallError(f"{' '.join(argv)} trả mã {result.returncode}: {(result.stderr or '').strip()}")
        return result

    def _run(self, args: List[str], check: bool = True) -> int:
        """Chạy iptables với bảng đã cấu hình; trả về mã thoát."""
        return self._execute(args, check).returncode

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

    def _snapshot(self) -> Dict[str, List[List[str]]]:
        """Đọc toàn bảng để phân biệt chain thực sự thiếu với lỗi truy vấn iptables."""
        result = self._execute(["-S"])
        chains: Dict[str, List[List[str]]] = {}
        try:
            for line in result.stdout.splitlines():
                op, chain, *rule = shlex.split(line)
                if op in ("-P", "-N"):
                    chains[chain] = []
                elif op == "-A":
                    chains[chain].append(rule)
                else:
                    raise ValueError(line)
            if "INPUT" not in chains:
                raise ValueError("thiếu chain INPUT")
        except (KeyError, ValueError) as exc:
            raise FirewallError(f"Không đọc được bảng filter: {exc}") from exc
        return chains

    def _drop_ip(self, rule: List[str]) -> Optional[str]:
        if len(rule) != 4 or rule[0] != "-s" or rule[2:] != ["-j", "DROP"]:
            return None
        try:
            network = ipaddress.IPv4Network(rule[1], strict=False)
        except ValueError:
            return None
        if network.prefixlen == 32:
            return str(network.network_address)
        return None

    def ensure_setup(self) -> None:
        chains = self._snapshot()
        if BLOCK_CHAIN not in chains:
            self._run(["-N", BLOCK_CHAIN])
        jump = ["-j", BLOCK_CHAIN]
        if chains["INPUT"][:1] != [jump] or chains["INPUT"].count(jump) != 1:
            for rule in chains["INPUT"]:
                if rule == jump:
                    self._run(["-D", "INPUT", *rule])
            self._run(["-I", "INPUT", "1", *jump])

    def prune(self, known_ips: Set[str]) -> None:
        """Dọn rule lạ, trùng và rule không thuộc lượt chặn trong chain riêng."""
        seen = set()
        for rule in self._snapshot().get(BLOCK_CHAIN, []):
            ip = self._drop_ip(rule)
            if ip not in known_ips or ip in seen:
                try:
                    self._run(["-D", BLOCK_CHAIN, *rule])
                except FirewallError as exc:
                    logger.error("Không dọn được rule DROP cũ: %s", exc)
            else:
                seen.add(ip)

    def _drop_ips(self, chains: Dict[str, List[List[str]]]) -> List[str]:
        ips = [self._drop_ip(rule) for rule in chains.get(BLOCK_CHAIN, [])]
        if None in ips:
            raise FirewallError(f"{BLOCK_CHAIN} chứa rule chưa được đồng bộ")
        return ips

    def add(self, ip: str) -> None:
        ip = normalize_ip(ip)
        self.ensure_setup()
        chains = self._snapshot()
        if ip not in self._drop_ips(chains):
            self._run(["-A", BLOCK_CHAIN, "-s", ip, "-j", "DROP"])
        chains = self._snapshot()
        if chains["INPUT"][:1] != [["-j", BLOCK_CHAIN]] or ip not in self._drop_ips(chains):
            raise FirewallError(f"Chưa xác nhận được DROP cho {ip}")

    def remove(self, ip: str) -> None:
        ip = normalize_ip(ip)
        for rule in self._snapshot().get(BLOCK_CHAIN, []):
            if self._drop_ip(rule) == ip:
                self._run(["-D", BLOCK_CHAIN, *rule])
        if ip in self._drop_ips(self._snapshot()):
            raise FirewallError(f"DROP cho {ip} vẫn tồn tại")

    def flush(self) -> None:
        """Chỉ dọn rule thuộc chain DROP của tính năng và xác nhận đã dọn."""
        if BLOCK_CHAIN in self._snapshot():
            self._run(["-F", BLOCK_CHAIN])
        if self._snapshot().get(BLOCK_CHAIN):
            raise FirewallError(f"{BLOCK_CHAIN} vẫn còn rule")
