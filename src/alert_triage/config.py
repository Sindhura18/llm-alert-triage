"""Environment knowledge a classifier needs: which networks and accounts are ours.

Loaded from a TOML file so each deployment can describe its own estate
without code changes. See ``config/triage.toml`` for the example lab.
"""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG = Path("config/triage.toml")  # relative to the working directory


@dataclass(frozen=True)
class TriageContext:
    trusted_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    service_accounts: frozenset[str] = field(default_factory=frozenset)
    admin_accounts: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TriageContext:
        estate = data.get("estate", {})
        return cls(
            trusted_networks=tuple(
                ipaddress.ip_network(net) for net in estate.get("trusted_networks", [])
            ),
            service_accounts=frozenset(estate.get("service_accounts", [])),
            admin_accounts=frozenset(estate.get("admin_accounts", [])),
        )

    @classmethod
    def load(cls, path: Path | str | None = None) -> TriageContext:
        path = Path(path) if path else DEFAULT_CONFIG
        if not path.exists():
            return cls()
        with path.open("rb") as fh:
            return cls.from_dict(tomllib.load(fh))

    def is_trusted_ip(self, ip: str | None) -> bool:
        if not ip:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.trusted_networks)

    def is_external_ip(self, ip: str | None) -> bool:
        """True for a parseable address outside every trusted network."""
        if not ip:
            return False
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not self.is_trusted_ip(ip)

    def is_known_account(self, user: str | None) -> bool:
        return bool(user) and (user in self.service_accounts or user in self.admin_accounts)
