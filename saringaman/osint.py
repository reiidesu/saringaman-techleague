"""SSRF-hardened passive OSINT enrichment module (runs ONLY after human TRUE_FLAG).

Security controls:
- Rejects non-HTTP(S) schemes, credentials in URLs, non-standard ports.
- Blocks loopback, private, link-local, reserved, multicast, unspecified, CGNAT,
  and IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1).
- Blocks localhost / .local / .internal / cloud metadata hostnames.
- External HTTP lookups are disabled by default (opt-in via env flag) and use
  follow_redirects=False, strict timeouts, and byte-capped reads.
- Minimizes collected data: no automated third-party enumeration CLI commands or
  MD5 email Gravatar hashing.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_ALLOWED_PORTS = frozenset({None, 80, 443})
_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def is_safe_public_ip(ip_str: str) -> Tuple[bool, str]:
    """Return (is_safe, reason) for an IP address string."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False, "invalid_ip_format"

    # Unwrap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return False, "blocked_loopback"
    if ip_obj.is_private:
        return False, "blocked_private"
    if ip_obj.is_link_local:
        return False, "blocked_link_local"
    if ip_obj.is_reserved:
        return False, "blocked_reserved"
    if ip_obj.is_multicast:
        return False, "blocked_multicast"
    if ip_obj.is_unspecified:
        return False, "blocked_unspecified"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False, "blocked_cgnat"

    return True, "public_routable"


def validate_url_for_osint(raw_url: str) -> Tuple[bool, str, Optional[str]]:
    """Validate URL syntax, scheme, credentials, port, and hostname safety.

    Returns (is_safe, reason, normalized_hostname).
    """
    try:
        parsed = urlparse(raw_url.strip())
    except Exception:
        return False, "invalid_url", None

    if parsed.scheme.lower() not in ("http", "https"):
        return False, "blocked_scheme", None
    if parsed.username or parsed.password:
        return False, "blocked_embedded_credentials", None
    if parsed.port not in _ALLOWED_PORTS:
        return False, "blocked_port", None

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_hostname", None
    if host in _BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in _BLOCKED_SUFFIXES):
        return False, "blocked_internal_hostname", host

    # If hostname is an IP literal, validate it directly
    try:
        ipaddress.ip_address(host)
        safe_ip, reason = is_safe_public_ip(host)
        if not safe_ip:
            return False, reason, host
    except ValueError:
        pass

    return True, "ok", host


def resolve_host_safely(
    host: str,
    resolver: Optional[Callable[..., List]] = None,
) -> Dict[str, Any]:
    """Resolve a hostname and block any internal/private IP answers."""
    getaddr = resolver or socket.getaddrinfo
    try:
        infos = getaddr(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return {"domain": host, "status": "unresolved", "public_ips": []}

    raw_ips = sorted({str(info[4][0]) for info in infos if info and info[4]})
    public_ips: List[str] = []
    blocked: List[Dict[str, str]] = []
    for ip_str in raw_ips:
        ok, reason = is_safe_public_ip(ip_str)
        if ok:
            public_ips.append(ip_str)
        else:
            blocked.append({"reason": reason})

    if blocked and not public_ips:
        return {
            "domain": host,
            "status": "blocked_internal_resolution",
            "public_ips": [],
            "blocked_count": len(blocked),
        }

    return {
        "domain": host,
        "status": "resolved",
        "public_ips": public_ips[:5],
        "blocked_count": len(blocked),
    }


async def run_passive_osint(
    *,
    handle: str,
    email: Optional[str],
    ip_addr: Optional[str],
    raw_text: str,
    enable_external_lookups: bool = False,
    timeout_seconds: float = 4.0,
    max_response_bytes: int = 65536,
    enable_dns_resolution: bool = False,
    resolver: Optional[Callable[..., List]] = None,
) -> Dict[str, Any]:
    """Generate a minimized, SSRF-safe passive OSINT summary for privileged reviewers.

    By default, performs zero outbound network requests (both DNS and HTTP lookups
    are opt-in) to prevent SSRF, DNS exfiltration, and unintended metadata leakage.
    """
    clean_handle = handle.lstrip("@").strip()
    report: Dict[str, Any] = {
        "collection_policy": "minimized_post_true_flag",
        "external_lookups_enabled": enable_external_lookups,
        "handle_indicator": {
            "present": bool(clean_handle),
            "platform_check_recommended": bool(clean_handle),
        },
        "email_domain_intel": None,
        "ip_intel": None,
        "url_intel": [],
    }

    if email and "@" in email:
        normalized_email = email.strip().lower()
        domain = normalized_email.split("@", 1)[1].strip()
        # Only retain the domain (not the local-part email address) to minimize PII
        report["email_domain_intel"] = {
            "domain": domain,
            "local_part_retained": False,
        }

    if ip_addr and ip_addr.strip():
        safe_ip, reason = is_safe_public_ip(ip_addr)
        if not safe_ip:
            report["ip_intel"] = {
                "status": "blocked",
                "reason": reason,
            }
        else:
            ip_obj = ipaddress.ip_address(ip_addr.strip())
            info_entry: Dict[str, Any] = {
                "status": "public_ip_validated",
                "ip_version": ip_obj.version,
                "asn_org": None,
                "country": None,
            }
            if enable_external_lookups:
                try:
                    async with httpx.AsyncClient(
                        timeout=timeout_seconds,
                        follow_redirects=False,
                    ) as client:
                        async with client.stream(
                            "GET", f"https://ipinfo.io/{ip_obj}/json"
                        ) as resp:
                            if resp.status_code == 200:
                                chunks: List[bytes] = []
                                total = 0
                                async for chunk in resp.aiter_bytes():
                                    total += len(chunk)
                                    if total > max_response_bytes:
                                        raise ValueError("OSINT response exceeded size limit")
                                    chunks.append(chunk)
                                import json

                                data = json.loads(b"".join(chunks).decode("utf-8"))
                                info_entry["asn_org"] = str(data.get("org", ""))[:120] or None
                                info_entry["country"] = str(data.get("country", ""))[:8] or None
                                info_entry["status"] = "enriched"
                            else:
                                info_entry["status"] = f"lookup_http_{resp.status_code}"
                except Exception:
                    info_entry["status"] = "lookup_unavailable"
            report["ip_intel"] = info_entry

    urls = _URL_EXTRACT_RE.findall(raw_text)[:3]
    for raw_url in urls:
        safe_url, reason, host = validate_url_for_osint(raw_url)
        if not safe_url or not host:
            report["url_intel"].append(
                {
                    "status": "blocked",
                    "reason": reason,
                }
            )
            continue

        entry: Dict[str, Any] = {
            "domain": host,
            "status": "validated_no_dns",
            "public_ips": [],
        }
        if enable_dns_resolution:
            entry = resolve_host_safely(host, resolver=resolver)
        report["url_intel"].append(entry)

    return report
