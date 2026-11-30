from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver

from app.core.config import get_settings
from app.scanners.types import CheckResult


def _query_dns(domain: str, rtype: str, timeout: float = 5.0) -> List[str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(domain, rtype)
        results = []
        for rdata in answers:
            if rtype == "TXT":
                # Concatenate multi-string TXT chunks cleanly
                txt = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in getattr(rdata, "strings", [rdata.to_text()])
                )
                results.append(txt)
            else:
                results.append(rdata.to_text())
        return results
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException:
        raise


def run_dns_checks(domain: str, dkim_selector: Optional[str] = None) -> Dict[str, Any]:
    """
    Perform passive DNS security checks:
    - A/AAAA/MX/TXT/NS/CAA records
    - SPF record presence & policy
    - DMARC record presence & policy
    - DKIM only when selector is known or discoverable
    """
    settings = get_settings()
    timeout = min(float(settings.SCAN_TIMEOUT_SECONDS), 6.0)
    checks: List[CheckResult] = []
    records: Dict[str, List[str]] = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "NS": [],
        "TXT": [],
        "CAA": [],
        "DMARC": [],
        "DKIM": [],
    }

    # 1. DNS Resolution (5 pts)
    dns_error: Optional[str] = None
    try:
        records["A"] = _query_dns(domain, "A", timeout)
        records["AAAA"] = _query_dns(domain, "AAAA", timeout)
        records["MX"] = _query_dns(domain, "MX", timeout)
        records["NS"] = _query_dns(domain, "NS", timeout)
        records["TXT"] = _query_dns(domain, "TXT", timeout)
        records["CAA"] = _query_dns(domain, "CAA", timeout)
    except dns.exception.DNSException as exc:
        dns_error = str(exc)

    if dns_error and not records["A"] and not records["AAAA"]:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_resolution",
                title="DNS Resolution Failed",
                description=f"Unable to resolve DNS records for {domain}: {dns_error}",
                severity="high",
                status="unknown",
                evidence={"error": dns_error},
                recommendation="Verify authoritative DNS nameservers and domain registration.",
                weight=15.0,
            )
        )
        return {"checks": checks, "records": records}

    if records["A"] or records["AAAA"]:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_resolution",
                title="DNS Resolution Succeeded",
                description=f"Domain resolved to {len(records['A'])} IPv4 and {len(records['AAAA'])} IPv6 address(es).",
                severity="info",
                status="passed",
                evidence={"A": records["A"], "AAAA": records["AAAA"], "NS": records["NS"], "CAA": records["CAA"]},
                recommendation=None,
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_resolution",
                title="No A or AAAA DNS Records Found",
                description=f"No IPv4 (A) or IPv6 (AAAA) records were returned for {domain}.",
                severity="high",
                status="failed",
                evidence={"records": records},
                recommendation="Configure valid A/AAAA DNS records pointing to your web server or CDN.",
                weight=5.0,
            )
        )

    # 2. SPF Record Presence (5 pts)
    spf_records = [txt for txt in records["TXT"] if txt.lower().startswith("v=spf1")]
    if not spf_records:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_spf",
                title="Missing SPF Record",
                description="No SPF (v=spf1) TXT record found. Without SPF, unauthorized senders may more easily spoof emails from your domain.",
                severity="medium",
                status="failed",
                evidence={"txt_count": len(records["TXT"])},
                recommendation="Publish an SPF TXT record (e.g., 'v=spf1 -all' if the domain does not send email, or list authorized mail servers).",
                weight=5.0,
            )
        )
    elif len(spf_records) > 1:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_spf",
                title="Multiple SPF Records Found",
                description="RFC 7208 allows only one SPF TXT record per domain; multiple SPF records cause PermError failures.",
                severity="medium",
                status="warning",
                evidence={"spf_records": spf_records},
                recommendation="Consolidate all authorized senders into a single v=spf1 TXT record.",
                weight=5.0,
            )
        )
    elif "+all" in spf_records[0].lower():
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_spf",
                title="Overly Permissive SPF Record (+all)",
                description="SPF record uses '+all', permitting any host on the internet to send mail on behalf of your domain.",
                severity="high",
                status="failed",
                evidence={"spf_record": spf_records[0]},
                recommendation="Replace '+all' with '-all' or '~all' and list only authorized mail servers.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_spf",
                title="SPF Record Configured",
                description="A valid SPF (v=spf1) record is published in DNS.",
                severity="info",
                status="passed",
                evidence={"spf_record": spf_records[0]},
                recommendation=None,
                weight=5.0,
            )
        )

    # 3. DMARC Record Presence (5 pts)
    try:
        dmarc_records = _query_dns(f"_dmarc.{domain}", "TXT", timeout)
    except dns.exception.DNSException:
        dmarc_records = []
    dmarc_valid = [rec for rec in dmarc_records if rec.lower().startswith("v=dmarc1")]
    records["DMARC"] = dmarc_valid

    if not dmarc_valid:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_dmarc",
                title="Missing DMARC Record",
                description=f"No DMARC record found at _dmarc.{domain}. DMARC instructs receiving servers how to handle unauthenticated email.",
                severity="medium",
                status="failed",
                evidence={"queried": f"_dmarc.{domain}"},
                recommendation=f"Publish a TXT record at _dmarc.{domain} (start with 'v=DMARC1; p=quarantine; rua=mailto:security@{domain}' and move toward p=reject).",
                weight=5.0,
            )
        )
    elif "p=none" in dmarc_valid[0].lower():
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_dmarc",
                title="DMARC Record in Monitoring-Only Mode (p=none)",
                description="DMARC is present with p=none, which monitors reports but does not quarantine or reject spoofed emails.",
                severity="low",
                status="warning",
                evidence={"dmarc_record": dmarc_valid[0]},
                recommendation="After reviewing DMARC aggregate reports, tighten the policy to p=quarantine or p=reject.",
                weight=5.0,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_dmarc",
                title="DMARC Policy Enforced",
                description="A DMARC record with an enforcement policy (quarantine/reject) is configured.",
                severity="info",
                status="passed",
                evidence={"dmarc_record": dmarc_valid[0]},
                recommendation=None,
                weight=5.0,
            )
        )

    # 4. DKIM only when selector is known or discoverable (0 penalty if unknown)
    selectors_to_check = [dkim_selector] if dkim_selector else ["default", "google", "selector1", "selector2", "k1"]
    found_dkim: List[Dict[str, str]] = []
    for sel in selectors_to_check:
        if not sel:
            continue
        qname = f"{sel}._domainkey.{domain}"
        try:
            dkim_txts = _query_dns(qname, "TXT", timeout)
            for txt in dkim_txts:
                if "v=dkim1" in txt.lower() or "p=" in txt.lower():
                    found_dkim.append({"selector": sel, "record": txt[:200]})
                    records["DKIM"].append(f"{sel}: {txt[:200]}")
        except dns.exception.DNSException:
            continue

    if found_dkim:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_dkim",
                title="DKIM Public Key Discovered",
                description=f"Discovered DKIM selector(s): {', '.join(d['selector'] for d in found_dkim)}.",
                severity="info",
                status="passed",
                evidence={"discovered_dkim": found_dkim},
                recommendation=None,
                weight=0.0,
                applicable=False,
            )
        )
    else:
        checks.append(
            CheckResult(
                category="dns",
                check_key="dns_dkim",
                title="DKIM Selector Not Known / Not Discovered",
                description="DKIM uses domain-specific selectors that cannot be exhaustively enumerated externally. No common selector was discovered, so DKIM is marked skipped without penalty.",
                severity="info",
                status="skipped",
                evidence={"checked_selectors": selectors_to_check},
                recommendation="If your domain sends email, verify your mail provider's DKIM selector is active.",
                weight=0.0,
                applicable=False,
            )
        )

    return {"checks": checks, "records": records}
