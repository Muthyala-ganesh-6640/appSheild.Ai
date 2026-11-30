from dataclasses import dataclass
import ipaddress
import re
import socket
from typing import List, Optional, Tuple
from urllib.parse import urlparse

from app.core.config import get_settings

DOMAIN_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}
BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".home",
    ".lan",
)
ALLOWED_PORTS = {80, 443}
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


class SSRFValidationError(ValueError):
    """Raised when a URL, domain, port, redirect, or resolved IP fails SSRF checks."""


@dataclass
class ValidatedTarget:
    domain: str
    scheme: str
    port: int
    url: str
    resolved_ips: List[str]


def is_ip_public_and_safe(ip_str: str, allow_private: bool = False) -> bool:
    """Validate an IPv4 or IPv6 address is globally routable and not internal/reserved."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if allow_private:
        return True

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return False

    if not ip_obj.is_global:
        return False

    return True


def is_valid_domain_name(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    host = hostname.rstrip(".")
    # Reject raw IP literals as website domains
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass

    labels = host.split(".")
    if len(labels) < 2:
        return False
    if any(not DOMAIN_LABEL_RE.match(label) for label in labels):
        return False
    # TLD cannot be all-numeric
    if labels[-1].isdigit():
        return False
    return True


def normalize_website_input(raw_input: str) -> Tuple[str, str]:
    """
    Validate and normalize a user-submitted website domain or URL.
    Returns (canonical_domain, normalized_url).
    """
    value = (raw_input or "").strip()
    if not value:
        raise SSRFValidationError("Website URL or domain is required.")
    if any(ch.isspace() for ch in value) or any(ord(ch) < 32 for ch in value):
        raise SSRFValidationError("Website URL contains invalid whitespace or control characters.")

    if "://" not in value:
        value = f"https://{value}"

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFValidationError("Only http and https URLs are permitted.")

    if parsed.username or parsed.password:
        raise SSRFValidationError("Credentials in URL are not permitted.")

    if not parsed.hostname:
        raise SSRFValidationError("Invalid domain or URL: missing hostname.")

    hostname = parsed.hostname.lower().rstrip(".")

    if hostname in BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise SSRFValidationError("Localhost, internal, and metadata hostnames are blocked.")

    try:
        ipaddress.ip_address(hostname)
        raise SSRFValidationError("Direct IP addresses are not permitted; enter a valid domain name.")
    except ValueError:
        pass

    if not is_valid_domain_name(hostname):
        raise SSRFValidationError(f"'{hostname}' is not a valid public domain name.")

    if parsed.port is not None and parsed.port not in ALLOWED_PORTS:
        raise SSRFValidationError("Only standard HTTP (80) and HTTPS (443) ports are allowed.")

    port_suffix = f":{parsed.port}" if parsed.port and (
        (scheme == "http" and parsed.port != 80) or (scheme == "https" and parsed.port != 443)
    ) else ""
    normalized_url = f"{scheme}://{hostname}{port_suffix}"
    return hostname, normalized_url


def validate_url_for_scan(
    url: str,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[set[int]] = None,
) -> ValidatedTarget:
    """
    Strictly validate a target URL before making any outbound connection:
    - Scheme must be http or https
    - No userinfo
    - Hostname cannot be blocked/internal
    - Port must be 80/443 (unless explicitly overridden in controlled local tests)
    - Resolve DNS and ensure EVERY returned IP is globally routable & safe
    """
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.ALLOW_PRIVATE_SCAN_TARGETS

    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise SSRFValidationError(f"Blocked URL scheme '{scheme}'. Only HTTP/HTTPS allowed.")

    if parsed.username or parsed.password:
        raise SSRFValidationError("URL userinfo is not allowed.")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise SSRFValidationError("Target URL missing hostname.")

    if not allow_private:
        if hostname in BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
            raise SSRFValidationError(f"Blocked internal or metadata hostname: {hostname}")
        # Also block raw IP literals for public scanning
        try:
            ip_lit = ipaddress.ip_address(hostname)
            if not is_ip_public_and_safe(str(ip_lit), allow_private=False):
                raise SSRFValidationError(f"Blocked non-public IP literal: {hostname}")
            raise SSRFValidationError("Direct IP scanning is disabled; scan verified domain names only.")
        except ValueError:
            pass

    port = parsed.port or (443 if scheme == "https" else 80)
    permitted_ports = allowed_ports_override if (allow_private and allowed_ports_override) else ALLOWED_PORTS
    if port not in permitted_ports:
        raise SSRFValidationError(f"Blocked non-standard port {port}. Only ports {sorted(permitted_ports)} are allowed.")

    resolved_ips = resolve_and_validate_host(hostname, port, allow_private=allow_private)
    return ValidatedTarget(
        domain=hostname,
        scheme=scheme,
        port=port,
        url=url,
        resolved_ips=resolved_ips,
    )


def resolve_and_validate_host(hostname: str, port: int = 443, allow_private: bool = False) -> List[str]:
    """Resolve hostname via system DNS and verify every resulting IP address is safe."""
    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFValidationError(f"DNS resolution failed for {hostname}: {exc}") from exc

    ips: List[str] = []
    seen = set()
    for entry in addrinfo:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0].split("%")[0]  # strip IPv6 zone ID if any
        if not is_ip_public_and_safe(ip_str, allow_private=allow_private):
            raise SSRFValidationError(
                f"SSRF protection blocked connection to {hostname} (resolved to restricted IP {ip_str})."
            )
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)

    if not ips:
        raise SSRFValidationError(f"No valid IP addresses resolved for {hostname}.")
    return ips
