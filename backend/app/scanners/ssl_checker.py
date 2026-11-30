from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Dict, List, Optional

import certifi
from cryptography import x509
from cryptography.hazmat.backends import default_backend

from app.core.config import get_settings
from app.core.ssrf import SSRFValidationError, validate_url_for_scan
from app.scanners.types import CheckResult


def _format_name(name: x509.Name) -> str:
    parts = []
    for attr in name:
        parts.append(f"{attr.oid._name}={attr.value}")
    return ", ".join(parts)


def _extract_san_dns_names(cert: x509.Certificate) -> List[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return []


def run_ssl_checks(
    domain: str,
    port: int = 443,
    allow_private: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Perform real, non-invasive SSL/TLS inspection on domain:port.
    Returns {"checks": List[CheckResult], "metadata": Dict[str, Any]}.
    """
    settings = get_settings()
    timeout = settings.SCAN_TIMEOUT_SECONDS
    checks: List[CheckResult] = []
    metadata: Dict[str, Any] = {
        "https_available": False,
        "tls_version": None,
        "cipher": None,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "days_until_expiry": None,
        "san_dns_names": [],
        "chain_valid": False,
        "hostname_matched": False,
    }

    try:
        validate_url_for_scan(
            f"https://{domain}:{port}" if port != 443 else f"https://{domain}",
            allow_private=allow_private,
            allowed_ports_override={port} if allow_private else None,
        )
    except SSRFValidationError as exc:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_https_available",
                title="HTTPS & SSL/TLS Availability",
                description=f"SSL/TLS check blocked by SSRF/target validation: {exc}",
                severity="high",
                status="unknown",
                evidence={"error": str(exc)},
                recommendation="Verify the domain resolves to a valid public IP address.",
                weight=25.0,
            )
        )
        return {"checks": checks, "metadata": metadata}

    # First attempt strict verified TLS handshake
    strict_ctx = ssl.create_default_context(cafile=certifi.where())
    strict_ctx.check_hostname = True
    strict_ctx.verify_mode = ssl.CERT_REQUIRED

    der_cert: Optional[bytes] = None
    tls_version: Optional[str] = None
    cipher_info: Optional[tuple] = None
    chain_valid = False
    hostname_matched = False
    verification_error: Optional[str] = None

    try:
        with socket.create_connection((domain, port), timeout=timeout) as raw_sock:
            with strict_ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                der_cert = tls_sock.getpeercert(binary_form=True)
                tls_version = tls_sock.version()
                cipher_info = tls_sock.cipher()
                chain_valid = True
                hostname_matched = True
                metadata["https_available"] = True
    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)
        # Retrieve certificate without verification purely to inspect metadata/expiry/issuer
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((domain, port), timeout=timeout) as raw_sock:
                with unverified_ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                    der_cert = tls_sock.getpeercert(binary_form=True)
                    tls_version = tls_sock.version()
                    cipher_info = tls_sock.cipher()
                    metadata["https_available"] = True
        except Exception as inner_exc:
            verification_error = f"{verification_error}; fallback inspect failed: {inner_exc}"
    except (socket.timeout, ConnectionRefusedError, OSError, ssl.SSLError) as exc:
        verification_error = str(exc)

    if not metadata["https_available"] or der_cert is None:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_https_available",
                title="HTTPS & TLS Handshake Unavailable",
                description=f"Could not establish an HTTPS TLS connection to {domain}:{port}.",
                severity="critical",
                status="failed",
                evidence={"domain": domain, "port": port, "error": verification_error or "Connection failed"},
                recommendation="Enable HTTPS on port 443 with a valid TLS certificate issued by a trusted Certificate Authority.",
                weight=25.0,
            )
        )
        return {"checks": checks, "metadata": metadata}

    # Parse X.509 certificate safely
    cert = x509.load_der_x509_certificate(der_cert, default_backend())
    now = datetime.now(timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    days_left = (not_after - now).days
    issuer_str = _format_name(cert.issuer)
    subject_str = _format_name(cert.subject)
    san_names = _extract_san_dns_names(cert)

    metadata.update(
        {
            "tls_version": tls_version,
            "cipher": cipher_info[0] if cipher_info else None,
            "issuer": issuer_str,
            "subject": subject_str,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_until_expiry": days_left,
            "san_dns_names": san_names,
            "chain_valid": chain_valid,
            "hostname_matched": hostname_matched,
        }
    )

    # 1. HTTPS availability (5 pts)
    checks.append(
        CheckResult(
            category="ssl",
            check_key="ssl_https_available",
            title="HTTPS Endpoint Reachable",
            description=f"HTTPS TLS endpoint on {domain}:{port} accepted a TLS connection.",
            severity="info",
            status="passed",
            evidence={"domain": domain, "port": port, "tls_version": tls_version, "cipher": metadata["cipher"]},
            recommendation=None,
            weight=5.0,
        )
    )

    # 2. Chain & Hostname validation (8 pts)
    if chain_valid and hostname_matched:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_certificate_valid",
                title="Trusted SSL Certificate & Hostname Match",
                description="SSL certificate chain is trusted by system/CA store and matches the target hostname.",
                severity="info",
                status="passed",
                evidence={
                    "issuer": issuer_str,
                    "subject": subject_str,
                    "san_dns_names": san_names,
                    "chain_valid": True,
                    "hostname_matched": True,
                },
                recommendation=None,
                weight=8.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_certificate_valid",
                title="SSL Certificate Trust or Hostname Validation Failed",
                description=f"TLS certificate validation failed: {verification_error}",
                severity="critical",
                status="failed",
                evidence={
                    "issuer": issuer_str,
                    "subject": subject_str,
                    "san_dns_names": san_names,
                    "error": verification_error,
                },
                recommendation="Install a valid certificate signed by a trusted CA with the domain listed in Subject Alternative Names (SAN).",
                weight=8.0,
            )
        )

    # 3. Certificate expiration (7 pts)
    if days_left < 0:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_expiration",
                title="SSL Certificate Expired",
                description=f"The SSL certificate expired {abs(days_left)} day(s) ago on {not_after.date().isoformat()}.",
                severity="critical",
                status="failed",
                evidence={"not_after": not_after.isoformat(), "days_until_expiry": days_left},
                recommendation="Renew and deploy a valid SSL certificate immediately and enable automated renewal (e.g., ACME/Certbot).",
                weight=7.0,
            )
        )
    elif days_left <= 14:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_expiration",
                title="SSL Certificate Expiring Soon (<= 14 Days)",
                description=f"The SSL certificate expires in {days_left} day(s) on {not_after.date().isoformat()}.",
                severity="high",
                status="warning",
                evidence={"not_after": not_after.isoformat(), "days_until_expiry": days_left},
                recommendation="Renew the SSL certificate promptly to prevent service outages and browser security errors.",
                weight=7.0,
            )
        )
    elif days_left <= 30:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_expiration",
                title="SSL Certificate Approaching Expiration (<= 30 Days)",
                description=f"The SSL certificate expires in {days_left} day(s) on {not_after.date().isoformat()}.",
                severity="medium",
                status="warning",
                evidence={"not_after": not_after.isoformat(), "days_until_expiry": days_left},
                recommendation="Schedule or verify automated certificate renewal ahead of expiration.",
                weight=7.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_expiration",
                title="SSL Certificate Validity Period Healthy",
                description=f"SSL certificate is valid for {days_left} more day(s) (expires {not_after.date().isoformat()}).",
                severity="info",
                status="passed",
                evidence={
                    "not_before": not_before.isoformat(),
                    "not_after": not_after.isoformat(),
                    "days_until_expiry": days_left,
                },
                recommendation=None,
                weight=7.0,
            )
        )

    # 4. TLS protocol version (5 pts)
    if tls_version in {"TLSv1.3", "TLSv1.2"}:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_tls_version",
                title=f"Modern TLS Protocol Negotiated ({tls_version})",
                description=f"Server negotiated {tls_version}, which is considered secure when paired with modern ciphers.",
                severity="info",
                status="passed",
                evidence={"tls_version": tls_version, "cipher": metadata["cipher"]},
                recommendation=None,
                weight=5.0,
            )
        )
    elif tls_version:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_tls_version",
                title=f"Deprecated TLS Protocol Negotiated ({tls_version})",
                description=f"Server negotiated deprecated protocol {tls_version}. Legacy TLS versions have known cryptographic weaknesses.",
                severity="high",
                status="failed",
                evidence={"tls_version": tls_version, "cipher": metadata["cipher"]},
                recommendation="Disable TLS 1.0 and TLS 1.1 on your web server or load balancer and require TLS 1.2 or TLS 1.3.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="ssl",
                check_key="ssl_tls_version",
                title="TLS Protocol Version Unknown",
                description="Could not determine negotiated TLS protocol version.",
                severity="low",
                status="unknown",
                evidence={},
                recommendation="Verify server supports TLS 1.2 and TLS 1.3.",
                weight=5.0,
            )
        )

    return {"checks": checks, "metadata": metadata}
