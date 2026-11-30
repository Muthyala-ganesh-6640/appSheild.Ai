from dataclasses import dataclass
import logging
import secrets
import ssl
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import httpx

from app.core.ssrf import SSRFValidationError
from app.scanners.ssrf_client import fetch_url_safely

logger = logging.getLogger("appshield.verification")

VERIFICATION_STATUS_LABELS = {
    "pending": "Pending Verification",
    "verified": "Verified",
    "file_not_found": "File Not Found",
    "token_mismatch": "Token Mismatch",
    "invalid_verification_response": "Invalid Verification Response",
    "dns_not_propagated": "DNS Not Propagated",
    "connection_failed": "Connection Failed",
    "verification_failed": "Verification Failed",
}


@dataclass
class VerificationOutcome:
    verified: bool
    status: str
    status_label: str
    checked_url: str
    message: str
    http_status: Optional[int] = None
    content_type: Optional[str] = None


def verification_status_label(status_code: str) -> str:
    return VERIFICATION_STATUS_LABELS.get(status_code, "Verification Failed")


def generate_verification_token() -> str:
    return f"appshield-verify-{secrets.token_urlsafe(24)}"


def expected_well_known_url(domain: str, scheme: str = "https", port: Optional[int] = None) -> str:
    if port and ((scheme == "https" and port != 443) or (scheme == "http" and port != 80)):
        return f"{scheme}://{domain}:{port}/.well-known/appshield-verification.txt"
    return f"{scheme}://{domain}/.well-known/appshield-verification.txt"


def build_verification_instructions(domain: str, token: str) -> dict:
    return {
        "dns_txt_host": f"_appshield-verification.{domain}",
        "dns_txt_value": token,
        "http_well_known_url": expected_well_known_url(domain, "https"),
        "http_well_known_content": token,
    }


def _query_txt_records(hostname: str, timeout: float = 5.0) -> List[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.cache = None
    try:
        answers = resolver.resolve(hostname, "TXT")
        values = []
        for rdata in answers:
            txt = "".join(
                part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                for part in getattr(rdata, "strings", [rdata.to_text()])
            )
            values.append(txt.strip().strip('"'))
        return values
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []


def _hostname_matches_domain(final_url: str, registered_domain: str) -> bool:
    host = (urlparse(final_url).hostname or "").lower().rstrip(".")
    dom = registered_domain.lower().rstrip(".")
    return host == dom or host == f"www.{dom}"


def _is_tls_or_cert_error(exc: Exception) -> bool:
    cur: Optional[BaseException] = exc
    while cur is not None:
        if isinstance(cur, ssl.SSLError):
            return True
        msg = str(cur).lower()
        if any(tok in msg for tok in ("certificate", "ssl", "tls", "cert_")):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _detect_response_kind(content_type: str, body_text: str) -> str:
    ct_lower = (content_type or "").lower()
    body_head = (body_text or "").lstrip()[:256].lower()
    if (
        "text/html" in ct_lower
        or "application/xhtml" in ct_lower
        or body_head.startswith("<!doctype html")
        or body_head.startswith("<html")
        or body_head.startswith("<head")
        or body_head.startswith("<body")
        or "<html" in body_head
    ):
        return "html"
    if "application/json" in ct_lower or body_head.startswith("{") or body_head.startswith("["):
        return "json"
    if not ct_lower or "text/plain" in ct_lower:
        return "plain_text"
    return "other"


def _verify_dns_txt(domain: str, expected_token: str) -> VerificationOutcome:
    hosts_to_check = [f"_appshield-verification.{domain}", domain]
    checked_target = f"TXT {hosts_to_check[0]}"
    all_records: List[str] = []

    try:
        for host in hosts_to_check:
            records = _query_txt_records(host)
            all_records.extend(records)
            for rec in records:
                cleaned = rec.strip()
                if cleaned == expected_token or cleaned == f"appshield={expected_token}":
                    logger.info("DNS TXT verification succeeded for domain=%s target=%s", domain, host)
                    return VerificationOutcome(
                        verified=True,
                        status="verified",
                        status_label="Verified",
                        checked_url=f"TXT {host}",
                        message=f"Verified DNS TXT record on {host}.",
                    )

        has_other_appshield_token = any("appshield-verify-" in r for r in all_records)
        if has_other_appshield_token:
            logger.info("DNS TXT token mismatch for domain=%s", domain)
            return VerificationOutcome(
                verified=False,
                status="token_mismatch",
                status_label="Token Mismatch",
                checked_url=checked_target,
                message=(
                    f"A different AppShield verification token was found in DNS TXT records for {domain}. "
                    f"Update the TXT record at {hosts_to_check[0]} with your current token and retry."
                ),
            )

        logger.info("DNS TXT record not propagated for domain=%s", domain)
        return VerificationOutcome(
            verified=False,
            status="dns_not_propagated",
            status_label="DNS Not Propagated",
            checked_url=checked_target,
            message=(
                f"Expected TXT record was not found on {hosts_to_check[0]} or {domain}. "
                "DNS changes can take several minutes to propagate; please retry verification shortly."
            ),
        )
    except dns.exception.Timeout:
        logger.warning("DNS TXT lookup timed out for domain=%s", domain)
        return VerificationOutcome(
            verified=False,
            status="connection_failed",
            status_label="Connection Failed",
            checked_url=checked_target,
            message=f"DNS lookup timed out while querying TXT records for {hosts_to_check[0]}. Please retry.",
        )
    except dns.exception.DNSException as exc:
        logger.warning("DNS TXT lookup failed for domain=%s: %s", domain, type(exc).__name__)
        return VerificationOutcome(
            verified=False,
            status="connection_failed",
            status_label="Connection Failed",
            checked_url=checked_target,
            message=f"DNS lookup failed while checking {hosts_to_check[0]}: {exc}",
        )


def _evaluate_http_response(resp, expected_url: str, domain: str, expected_token: str) -> VerificationOutcome:
    content_type = resp.headers.get("content-type", "")
    response_kind = _detect_response_kind(content_type, resp.body_text)
    cleaned_body = (resp.body_text or "").strip()
    token_matches = response_kind == "plain_text" and resp.status_code == 200 and cleaned_body == expected_token

    # Safe debug logging (never logs the complete verification token)
    logger.info(
        "HTTP verification check: requested_url=%s http_status=%s content_type=%r final_url=%s response_kind=%s token_matched=%s",
        expected_url,
        resp.status_code,
        content_type,
        resp.final_url,
        response_kind,
        token_matches,
    )

    if not _hostname_matches_domain(resp.final_url, domain):
        final_host = urlparse(resp.final_url).hostname or "unknown"
        return VerificationOutcome(
            verified=False,
            status="verification_failed",
            status_label="Verification Failed",
            checked_url=expected_url,
            http_status=resp.status_code,
            content_type=content_type or None,
            message=(
                f"Verification failed: {expected_url} redirected to an unrelated domain ({final_host}). "
                f"The file must be served directly on {domain}."
            ),
        )

    if resp.status_code == 200:
        if response_kind == "html":
            return VerificationOutcome(
                verified=False,
                status="invalid_verification_response",
                status_label="Invalid Verification Response",
                checked_url=expected_url,
                http_status=resp.status_code,
                content_type=content_type or "text/html",
                message=(
                    f"{expected_url} returned HTML (Content-Type: {content_type or 'text/html'}) instead of a "
                    "plain-text verification file. This typically happens when an SPA router fallback serves index.html "
                    "for /.well-known/ paths or the file is not deployed at the website root."
                ),
            )
        if response_kind != "plain_text":
            return VerificationOutcome(
                verified=False,
                status="invalid_verification_response",
                status_label="Invalid Verification Response",
                checked_url=expected_url,
                http_status=resp.status_code,
                content_type=content_type or None,
                message=(
                    f"{expected_url} returned Content-Type '{content_type}' instead of text/plain. "
                    "Configure your hosting server to serve /.well-known/appshield-verification.txt as text/plain."
                ),
            )
        if token_matches:
            return VerificationOutcome(
                verified=True,
                status="verified",
                status_label="Verified",
                checked_url=expected_url,
                http_status=resp.status_code,
                content_type=content_type or "text/plain",
                message=f"Verified domain ownership via exact plain-text token match at {expected_url}.",
            )
        return VerificationOutcome(
            verified=False,
            status="token_mismatch",
            status_label="Token Mismatch",
            checked_url=expected_url,
            http_status=resp.status_code,
            content_type=content_type or "text/plain",
            message=(
                f"File at {expected_url} returned HTTP 200 (text/plain), but its contents did not match the "
                "current verification token stored for this domain. Update the file with the exact token and retry."
            ),
        )

    if resp.status_code == 404:
        return VerificationOutcome(
            verified=False,
            status="file_not_found",
            status_label="File Not Found",
            checked_url=expected_url,
            http_status=resp.status_code,
            content_type=content_type or None,
            message=f"{expected_url} returned HTTP 404 (Not Found). Upload the verification file and retry.",
        )

    if resp.status_code in {401, 403}:
        return VerificationOutcome(
            verified=False,
            status="verification_failed",
            status_label="Verification Failed",
            checked_url=expected_url,
            http_status=resp.status_code,
            content_type=content_type or None,
            message=(
                f"{expected_url} returned HTTP {resp.status_code} (Access Denied). "
                "Ensure /.well-known/appshield-verification.txt is publicly readable."
            ),
        )

    return VerificationOutcome(
        verified=False,
        status="verification_failed",
        status_label="Verification Failed",
        checked_url=expected_url,
        http_status=resp.status_code,
        content_type=content_type or None,
        message=f"{expected_url} returned unexpected HTTP status {resp.status_code}.",
    )


def _verify_http_well_known(
    domain: str,
    expected_token: str,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[Set[int]] = None,
    client_override=None,
    https_port: int = 443,
    http_port: int = 80,
) -> VerificationOutcome:
    https_url = expected_well_known_url(domain, "https", port=https_port)
    http_url = expected_well_known_url(domain, "http", port=http_port)

    # Always attempt HTTPS first (matching the HTTPS URL shown to the user)
    try:
        resp = fetch_url_safely(
            https_url,
            follow_redirects=True,
            max_bytes=4096,
            timeout_seconds=10,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
        )
        return _evaluate_http_response(resp, https_url, domain, expected_token)
    except SSRFValidationError as exc:
        logger.warning("SSRF blocked verification for url=%s", https_url)
        return VerificationOutcome(
            verified=False,
            status="verification_failed",
            status_label="Verification Failed",
            checked_url=https_url,
            message=f"Verification blocked by SSRF safety policy while checking {https_url}: {exc}",
        )
    except httpx.TimeoutException:
        logger.warning("Verification timeout for url=%s", https_url)
        return VerificationOutcome(
            verified=False,
            status="connection_failed",
            status_label="Connection Failed",
            checked_url=https_url,
            message=f"Request to {https_url} timed out. Check server availability and retry.",
        )
    except Exception as exc:
        if _is_tls_or_cert_error(exc):
            logger.warning("TLS/certificate error during verification for url=%s: %s", https_url, type(exc).__name__)
            return VerificationOutcome(
                verified=False,
                status="connection_failed",
                status_label="Connection Failed",
                checked_url=https_url,
                message=f"HTTPS TLS/certificate error when connecting to {https_url}: {exc}",
            )
        https_conn_err = exc

    # Only if HTTPS transport connection itself could not be established (not TLS error), check HTTP fallback
    try:
        resp_http = fetch_url_safely(
            http_url,
            follow_redirects=True,
            max_bytes=4096,
            timeout_seconds=10,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
        )
        return _evaluate_http_response(resp_http, http_url, domain, expected_token)
    except SSRFValidationError as exc:
        return VerificationOutcome(
            verified=False,
            status="verification_failed",
            status_label="Verification Failed",
            checked_url=http_url,
            message=f"Verification blocked by SSRF safety policy while checking {http_url}: {exc}",
        )
    except httpx.TimeoutException:
        return VerificationOutcome(
            verified=False,
            status="connection_failed",
            status_label="Connection Failed",
            checked_url=https_url,
            message=f"Could not connect to {https_url} ({https_conn_err}), and fallback {http_url} timed out.",
        )
    except Exception as http_exc:
        return VerificationOutcome(
            verified=False,
            status="connection_failed",
            status_label="Connection Failed",
            checked_url=https_url,
            message=f"Could not connect to {https_url} ({https_conn_err}) or {http_url} ({http_exc}).",
        )


def verify_domain_ownership(
    website: Dict[str, Any],
    method: str,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[Set[int]] = None,
    client_override=None,
    https_port: int = 443,
    http_port: int = 80,
) -> VerificationOutcome:
    """
    Verify domain ownership strictly via DNS TXT or .well-known file.
    Always compares against the current verification_token stored in MongoDB.
    """
    expected_token = str(website["verification_token"]).strip()
    domain = str(website["domain"]).strip().lower()

    if method == "dns_txt":
        return _verify_dns_txt(domain, expected_token)

    if method == "http_well_known":
        return _verify_http_well_known(
            domain=domain,
            expected_token=expected_token,
            allow_private=allow_private,
            allowed_ports_override=allowed_ports_override,
            client_override=client_override,
            https_port=https_port,
            http_port=http_port,
        )

    return VerificationOutcome(
        verified=False,
        status="verification_failed",
        status_label="Verification Failed",
        checked_url=expected_well_known_url(domain, "https"),
        message=f"Unsupported verification method: {method}",
    )
