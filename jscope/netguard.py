"""SSRF guard for the (gated) fetch/crawl paths.

The reaching-out features accept a URL and pull it. Without a guard they could
be pointed at cloud metadata (169.254.169.254), loopback, or RFC1918 internals —
so by default we resolve the host and refuse private/reserved targets. Callers
pass allow_internal=True to opt out (e.g. testing a localhost app on purpose).
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

# Hostnames for cloud metadata / link-local that must never be fetched by default.
_METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "metadata",
    "instance-data", "instance-data.ec2.internal",
}


class BlockedTarget(Exception):
    pass


def _resolve_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return [info[4][0] for info in infos]


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def is_internal(url: str) -> bool:
    """True if the URL's host is loopback / private / link-local / metadata."""
    host = (urlsplit(url).hostname or "").lower()
    if not host:
        return True
    if host in _METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        return True
    # literal IP?
    if _is_private_ip(host):
        return True
    # resolve DNS and reject if ANY resolved address is internal (DNS-rebinding safe)
    ips = _resolve_ips(host)
    if not ips:
        return False  # unresolvable — let the fetch fail normally, don't block
    return any(_is_private_ip(ip) for ip in ips)


def check_url(url: str, allow_internal: bool = False) -> None:
    """Raise BlockedTarget if the URL is internal and not explicitly allowed."""
    if allow_internal:
        return
    if is_internal(url):
        raise BlockedTarget(
            f"refusing to reach internal/reserved address: {url} "
            f"(pass --allow-internal to override)")
