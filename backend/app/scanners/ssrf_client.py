from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin

import httpx

from app.core.config import get_settings
from app.core.ssrf import SSRFValidationError, is_ip_public_and_safe, validate_url_for_scan
from app.scanners.types import HttpFetchResult


def fetch_url_safely(
    url: str,
    follow_redirects: bool = True,
    max_redirects: Optional[int] = None,
    timeout_seconds: Optional[int] = None,
    max_bytes: Optional[int] = None,
    allow_private: Optional[bool] = None,
    allowed_ports_override: Optional[Set[int]] = None,
    client_override: Optional[httpx.Client] = None,
) -> HttpFetchResult:
    """
    Safely perform an HTTP(S) GET request with strict SSRF protection at every redirect hop,
    response-size capping, and strict timeouts.
    """
    settings = get_settings()
    max_redirs = max_redirects if max_redirects is not None else settings.SCAN_MAX_REDIRECTS
    timeout = timeout_seconds if timeout_seconds is not None else settings.SCAN_TIMEOUT_SECONDS
    byte_limit = max_bytes if max_bytes is not None else settings.SCAN_MAX_RESPONSE_BYTES
    effective_allow_private = settings.ALLOW_PRIVATE_SCAN_TARGETS if allow_private is None else allow_private

    current_url = url
    redirect_chain: List[Dict[str, Any]] = []
    headers_req = {
        "User-Agent": settings.SCAN_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    owns_client = client_override is None
    client = client_override or httpx.Client(
        timeout=httpx.Timeout(timeout),
        follow_redirects=False,
        verify=True,
        trust_env=False,
    )

    try:
        for hop in range(max_redirs + 1):
            validate_url_for_scan(
                current_url,
                allow_private=effective_allow_private,
                allowed_ports_override=allowed_ports_override,
            )

            with client.stream("GET", current_url, headers=headers_req) as response:
                # Double-check actual peer IP if exposed by transport
                network_stream = response.extensions.get("network_stream")
                if network_stream is not None:
                    try:
                        peername = network_stream.get_extra_info("peername")
                        if peername and isinstance(peername, tuple):
                            peer_ip = str(peername[0]).split("%")[0]
                            if not is_ip_public_and_safe(peer_ip, allow_private=effective_allow_private):
                                raise SSRFValidationError(
                                    f"SSRF protection aborted response from restricted peer IP {peer_ip}."
                                )
                    except SSRFValidationError:
                        raise
                    except Exception:
                        pass

                status_code = response.status_code
                location = response.headers.get("location")

                if follow_redirects and status_code in {301, 302, 303, 307, 308} and location:
                    next_url = urljoin(current_url, location)
                    redirect_chain.append(
                        {
                            "hop": hop + 1,
                            "from_url": current_url,
                            "to_url": next_url,
                            "status_code": status_code,
                        }
                    )
                    if hop == max_redirs:
                        raise SSRFValidationError(
                            f"Exceeded maximum allowed redirects ({max_redirs})."
                        )
                    current_url = next_url
                    continue

                # Read capped response body
                chunks: List[bytes] = []
                total_read = 0
                for chunk in response.iter_bytes(chunk_size=16384):
                    if total_read + len(chunk) > byte_limit:
                        remaining = max(0, byte_limit - total_read)
                        if remaining:
                            chunks.append(chunk[:remaining])
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)

                body_bytes = b"".join(chunks)
                encoding = response.encoding or "utf-8"
                body_text = body_bytes.decode(encoding, errors="replace")

                # Preserve exact headers (case-insensitive normalized keys + raw Set-Cookie list)
                headers_dict: Dict[str, str] = {}
                for k, v in response.headers.items():
                    headers_dict[k.lower()] = v
                set_cookies = response.headers.get_list("set-cookie")

                return HttpFetchResult(
                    url=url,
                    final_url=str(response.url) if response.url else current_url,
                    status_code=status_code,
                    headers=headers_dict,
                    set_cookie_headers=set_cookies,
                    body_text=body_text,
                    redirect_chain=redirect_chain,
                    scheme="https" if current_url.lower().startswith("https://") else "http",
                )

        raise SSRFValidationError("Redirect loop exceeded maximum hops.")
    finally:
        if owns_client:
            client.close()
