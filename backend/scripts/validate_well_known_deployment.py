"""
Validate AppShield AI .well-known domain verification across:
1. Production Vite build output (frontend/dist/.well-known/appshield-verification.txt)
2. Hosting SPA rewrite exclusions (vercel.json, nginx.conf, netlify.toml, _redirects)
3. Live public HTTPS endpoint (HTTP 200, text/plain Content-Type, non-HTML body, exact MongoDB token match)

Usage:
    python -m scripts.validate_well_known_deployment --domain app.bytexl.ai
"""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Dict, List, Optional

from app.services.verification import _detect_response_kind, expected_well_known_url, verify_domain_ownership
from scripts.sync_well_known_file import fetch_current_token_from_mongo


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIST_DIR = REPO_ROOT / "frontend" / "dist"


@dataclass
class BuildCheckResult:
    ok: bool
    file_path: Path
    message: str


def validate_build_verification_file(dist_dir: Path, expected_token: str) -> BuildCheckResult:
    """Confirm .well-known/appshield-verification.txt exists in the production build dir and matches the expected token."""
    target = dist_dir / ".well-known" / "appshield-verification.txt"
    if not target.exists():
        return BuildCheckResult(False, target, f"Missing build verification file: {target}")

    raw = target.read_text(encoding="utf-8", errors="replace")
    if _detect_response_kind("text/plain", raw) == "html":
        return BuildCheckResult(False, target, f"Build verification file contains HTML instead of plain text: {target}")

    if raw.strip() != expected_token.strip():
        return BuildCheckResult(False, target, f"Build verification file contents do not match the current MongoDB token: {target}")

    return BuildCheckResult(True, target, f"Production build file matches exact MongoDB token ({len(raw.strip())} chars).")


def validate_hosting_configs(repo_root: Path = REPO_ROOT) -> Dict[str, bool]:
    """Verify repo hosting configuration files exclude /.well-known/ from SPA index.html rewrites and serve text/plain."""
    results: Dict[str, bool] = {}

    vercel_cfg = repo_root / "vercel.json"
    if vercel_cfg.exists():
        data = json.loads(vercel_cfg.read_text(encoding="utf-8"))
        rewrites = data.get("rewrites") or []
        headers = data.get("headers") or []
        has_rewrite_exclusion = any(
            ".well-known/" in str(r.get("source", "")) and "?!" in str(r.get("source", ""))
            for r in rewrites
        )
        has_plain_header = any(
            "/.well-known/" in str(h.get("source", ""))
            and any(
                hdr.get("key", "").lower() == "content-type" and "text/plain" in hdr.get("value", "").lower()
                for hdr in (h.get("headers") or [])
            )
            for h in headers
        )
        results["vercel.json"] = has_rewrite_exclusion and has_plain_header

    nginx_cfg = repo_root / "frontend" / "nginx.conf"
    if nginx_cfg.exists():
        text = nginx_cfg.read_text(encoding="utf-8")
        results["frontend/nginx.conf"] = (
            "location ^~ /.well-known/" in text and "default_type text/plain" in text and "try_files $uri =404" in text
        )

    netlify_cfg = repo_root / "frontend" / "netlify.toml"
    if netlify_cfg.exists():
        text = netlify_cfg.read_text(encoding="utf-8")
        results["frontend/netlify.toml"] = (
            "/.well-known/*" in text and "Content-Type = \"text/plain" in text
        )

    redirects_cfg = repo_root / "frontend" / "public" / "_redirects"
    if redirects_cfg.exists():
        text = redirects_cfg.read_text(encoding="utf-8")
        well_known_pos = text.find("/.well-known/*")
        catch_all_pos = text.find("/*")
        results["frontend/public/_redirects"] = (
            well_known_pos != -1 and catch_all_pos != -1 and well_known_pos < catch_all_pos
        )

    return results


def validate_public_verification_url(domain: str, expected_token: str) -> tuple[bool, dict]:
    """Check the public HTTPS .well-known URL cleanly and reject HTTP 200 HTML fallbacks or mismatched tokens."""
    outcome = verify_domain_ownership(
        {"domain": domain.strip().lower(), "verification_token": expected_token.strip()},
        method="http_well_known",
    )
    ct = (outcome.content_type or "").lower()
    is_plain_text = "text/plain" in ct
    ok = outcome.verified and outcome.http_status == 200 and is_plain_text
    return ok, {
        "checked_url": outcome.checked_url or expected_well_known_url(domain.strip().lower(), "https"),
        "http_status": outcome.http_status,
        "content_type": outcome.content_type,
        "status": outcome.status,
        "status_label": outcome.status_label,
        "verified": outcome.verified,
        "message": outcome.message,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Vite dist build and public URL for AppShield domain verification.")
    parser.add_argument("--domain", required=True, help="Registered domain to validate, e.g. app.bytexl.ai")
    parser.add_argument("--user-email", default=None, help="Optional owner email filter")
    parser.add_argument("--dist-dir", type=Path, default=DEFAULT_DIST_DIR, help="Vite production build output directory")
    parser.add_argument("--skip-public", action="store_true", help="Validate local build and hosting configs only")
    args = parser.parse_args()

    record = fetch_current_token_from_mongo(args.domain, user_email=args.user_email)
    token = record["token"]

    failures: List[str] = []

    hosting_checks = validate_hosting_configs(REPO_ROOT)
    for cfg_name, passed in hosting_checks.items():
        print(f"[HOSTING] {cfg_name}: {'PASS' if passed else 'FAIL'}")
        if not passed:
            failures.append(f"Hosting config check failed: {cfg_name}")

    build_res = validate_build_verification_file(args.dist_dir, token)
    print(f"[BUILD]   {build_res.file_path}: {'PASS' if build_res.ok else 'FAIL'} - {build_res.message}")
    if not build_res.ok:
        failures.append(build_res.message)

    if not args.skip_public:
        pub_ok, pub_info = validate_public_verification_url(args.domain, token)
        print(
            f"[PUBLIC]  {pub_info['checked_url']}: {'PASS' if pub_ok else 'FAIL'} | "
            f"status_label={pub_info['status_label']} | http_status={pub_info['http_status']} | "
            f"content_type={pub_info['content_type']} | detail={pub_info['message']}"
        )
        if not pub_ok:
            failures.append(pub_info["message"])

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
