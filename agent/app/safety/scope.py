"""Strict URL scope, port, and post-DNS IP validation."""

from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urljoin, urlparse

DEFAULT_ALLOWED_PORTS: frozenset[int] = frozenset({80, 443, 8000, 8001, 8080, 8443})


class ScopeViolationError(PermissionError):
    """Raised when an outbound URL or redirect target violates scope policy."""


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_link_local_or_metadata(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip_obj = _unwrap_ip(ip_obj)
    if ip_obj.is_link_local:
        return True
    # Cloud metadata IPv4 (169.254.169.254) and AWS/GCP/Azure IPv6 metadata (fd00:ec2::254)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return ip_obj in ipaddress.IPv4Network("169.254.0.0/16")
    return ip_obj in ipaddress.IPv6Network("fe80::/10") or str(ip_obj) == "fd00:ec2::254"


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip_obj = _unwrap_ip(ip_obj)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


@dataclass
class ScopeGuard:
    """Validates URLs against an explicit host/port allowlist and post-DNS IP rules."""

    allowed_hosts: set[str] = field(default_factory=set)
    allow_private_target_hosts: set[str] = field(default_factory=set)
    allowed_ports: set[int] = field(default_factory=lambda: set(DEFAULT_ALLOWED_PORTS))

    def __post_init__(self) -> None:
        self.allowed_hosts = {h.strip().lower() for h in self.allowed_hosts if h.strip()}
        self.allow_private_target_hosts = {
            h.strip().lower() for h in self.allow_private_target_hosts if h.strip()
        }
        self.allowed_ports = set(self.allowed_ports)

    @classmethod
    def from_env(cls) -> "ScopeGuard":
        """Construct a ScopeGuard from environment variables."""
        allowed_hosts = _parse_csv_set(os.getenv("ALLOWED_HOSTS"))
        target_url = os.getenv("TARGET_BASE_URL", "").strip()
        if target_url:
            parsed = urlparse(target_url)
            if parsed.hostname:
                allowed_hosts.add(parsed.hostname.lower())

        allow_private = _parse_csv_set(os.getenv("ALLOW_PRIVATE_TARGET_HOSTS"))
        raw_ports = os.getenv("ALLOWED_PORTS", "").strip()
        ports = (
            {int(p.strip()) for p in raw_ports.split(",") if p.strip()}
            if raw_ports
            else set(DEFAULT_ALLOWED_PORTS)
        )
        if target_url:
            parsed = urlparse(target_url)
            if parsed.port:
                ports.add(parsed.port)

        return cls(
            allowed_hosts=allowed_hosts,
            allow_private_target_hosts=allow_private,
            allowed_ports=ports,
        )

    def _resolve_ips(
        self, host: str, port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        # If host is already an IP literal, parse directly without DNS.
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            pass

        try:
            addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ScopeViolationError(f"DNS resolution failed for host '{host}': {exc}") from exc

        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for entry in addr_info:
            sockaddr = entry[4]
            if not sockaddr:
                continue
            raw_ip = sockaddr[0].split("%", 1)[0]
            ips.append(ipaddress.ip_address(raw_ip))

        if not ips:
            raise ScopeViolationError(f"DNS resolution returned no IP addresses for '{host}'")
        return ips

    def validate(self, url: str) -> str:
        """Validate scheme, host, port, and resolved IPs. Returns normalized URL."""
        if not url or not isinstance(url, str):
            raise ScopeViolationError("URL must be a non-empty string")

        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ScopeViolationError(f"Disallowed URL scheme '{scheme or '<empty>'}'")

        if parsed.username or parsed.password:
            raise ScopeViolationError("Credentials in URL authority are disallowed")

        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise ScopeViolationError(f"Missing hostname in URL '{url}'")

        if host not in self.allowed_hosts:
            raise ScopeViolationError(f"Host '{host}' is not in ALLOWED_HOSTS")

        port = parsed.port or (443 if scheme == "https" else 80)
        if port not in self.allowed_ports:
            raise ScopeViolationError(f"Port {port} is not in allowed ports")

        resolved_ips = self._resolve_ips(host, port)
        allow_private = host in self.allow_private_target_hosts

        for ip_obj in resolved_ips:
            # Link-local / cloud metadata IPs are NEVER permitted.
            if _is_link_local_or_metadata(ip_obj):
                raise ScopeViolationError(
                    f"Blocked link-local/metadata IP {ip_obj} resolved for '{host}'"
                )
            if _is_non_public_ip(ip_obj) and not allow_private:
                raise ScopeViolationError(
                    f"Blocked non-public IP {ip_obj} resolved for '{host}' "
                    "(not in ALLOW_PRIVATE_TARGET_HOSTS)"
                )

        return url.strip()

    def validate_redirect(self, base_url: str, location: str) -> str:
        """Resolve a redirect Location header against base_url and validate it."""
        if not location:
            raise ScopeViolationError("Empty redirect Location header")
        resolved = urljoin(base_url, location.strip())
        return self.validate(resolved)

    def add_allowed_hosts(self, hosts: Iterable[str]) -> None:
        """Add additional allowed hostnames at runtime (test/config helper)."""
        for host in hosts:
            if host and host.strip():
                self.allowed_hosts.add(host.strip().lower())
