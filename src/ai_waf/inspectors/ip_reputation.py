"""IP blacklist and whitelist inspector with O(1) exact and CIDR matching."""

import ipaddress
from pathlib import Path

from ai_waf.core.context import Decision, RequestContext

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _load_ip_entries(path: Path | None) -> tuple[set[IPAddress], tuple[IPNetwork, ...]]:
    ips: set[IPAddress] = set()
    networks: list[IPNetwork] = []
    if path is None or not path.is_file():
        return ips, ()

    with path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            entry = raw_line.split("#", 1)[0].strip()
            if not entry:
                continue
            if "/" in entry:
                networks.append(ipaddress.ip_network(entry, strict=False))
            else:
                ips.add(ipaddress.ip_address(entry))

    return ips, tuple(networks)


def _matches_ip(ip: IPAddress, ips: set[IPAddress], networks: tuple[IPNetwork, ...]) -> bool:
    return ip in ips or any(ip in network for network in networks)


class IPReputationInspector:
    """Inspect client IP addresses against optional whitelist and blacklist files."""

    name = "ip_reputation"

    def __init__(
        self,
        blacklist_path: Path | None = None,
        whitelist_path: Path | None = None,
        enforce_whitelist: bool = False,
    ) -> None:
        self.blacklist_path = blacklist_path
        self.whitelist_path = whitelist_path
        self.enforce_whitelist = enforce_whitelist
        self._blacklist_ips: set[IPAddress] = set()
        self._blacklist_networks: tuple[IPNetwork, ...] = ()
        self._whitelist_ips: set[IPAddress] = set()
        self._whitelist_networks: tuple[IPNetwork, ...] = ()
        self.reload()

    def reload(self) -> None:
        """Reload IP blacklist and whitelist entries from disk."""
        self._blacklist_ips, self._blacklist_networks = _load_ip_entries(self.blacklist_path)
        self._whitelist_ips, self._whitelist_networks = _load_ip_entries(self.whitelist_path)

    def inspect_request(self, ctx: RequestContext) -> Decision:
        """Evaluate client IP against whitelist and blacklist rules."""
        try:
            client_ip = ipaddress.ip_address(ctx.client_ip.strip())
        except ValueError:
            if self.enforce_whitelist:
                return Decision(
                    allowed=False,
                    action="block",
                    stage=self.name,
                    rule_id="IP-NOT-WHITELISTED",
                    reason=f"Invalid or unwhitelisted client IP: {ctx.client_ip!r}",
                )
            return Decision(allowed=True, action="allow", stage=self.name)

        if _matches_ip(client_ip, self._whitelist_ips, self._whitelist_networks):
            return Decision(allowed=True, action="allow", stage=self.name)

        if self.enforce_whitelist:
            return Decision(
                allowed=False,
                action="block",
                stage=self.name,
                rule_id="IP-NOT-WHITELISTED",
                reason=f"Client IP {ctx.client_ip} is not in whitelist",
            )

        if _matches_ip(client_ip, self._blacklist_ips, self._blacklist_networks):
            return Decision(
                allowed=False,
                action="block",
                stage=self.name,
                rule_id="IP-BLACKLIST",
                reason=f"Client IP {ctx.client_ip} matched blacklist",
            )

        return Decision(allowed=True, action="allow", stage=self.name)
