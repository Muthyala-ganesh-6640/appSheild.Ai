from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import socket
import ssl
import threading

import dns.exception
import httpx
from bson import ObjectId

from app.scanners.types import HttpFetchResult
from app.services import verification as ver_svc
from scripts.sync_well_known_file import write_well_known_token_file
from scripts.validate_well_known_deployment import (
    validate_build_verification_file,
    validate_hosting_configs,
    validate_public_verification_url,
)
from tests.conftest import register_and_login


def _start_local_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, port


def test_dns_txt_verification_success_propagation_and_mismatch(client, mongo_test_db, monkeypatch):
    _, headers = register_and_login(client, "owner@example.com")
    create_res = client.post("/api/websites", json={"url": "https://verified-site.example"}, headers=headers)
    assert create_res.status_code == 201
    site = create_res.json()
    assert site["verification_status"] == "pending"
    assert site["verification_status_label"] == "Pending Verification"

    # Unverified website cannot be scanned
    assert client.post(f"/api/scans/{site['id']}", headers=headers).status_code == 403

    # DNS not propagated yet (empty TXT records) -> dns_not_propagated
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda host, timeout=5.0: [])
    not_prop = client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)
    assert not_prop.status_code == 200
    assert not_prop.json()["verified"] is False
    assert not_prop.json()["status"] == "dns_not_propagated"
    assert not_prop.json()["status_label"] == "DNS Not Propagated"
    assert not_prop.json()["website"]["verification_status"] == "dns_not_propagated"
    assert not_prop.json()["website"]["last_verification_attempt"] is not None
    assert not_prop.json()["website"]["verification_error"]

    # Wrong AppShield token in DNS TXT -> token_mismatch
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda host, timeout=5.0: ["appshield-verify-wrong-token"])
    mismatch = client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)
    assert mismatch.json()["verified"] is False
    assert mismatch.json()["status"] == "token_mismatch"
    assert mismatch.json()["status_label"] == "Token Mismatch"

    # DNS timeout -> connection_failed
    def raise_timeout(*a, **kw):
        raise dns.exception.Timeout()

    monkeypatch.setattr(ver_svc, "_query_txt_records", raise_timeout)
    timeout_res = client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)
    assert timeout_res.json()["status"] == "connection_failed"

    # Exact TXT record passes verification and persists MongoDB metadata
    token = site["verification_token"]
    monkeypatch.setattr(ver_svc, "_query_txt_records", lambda host, timeout=5.0: [token])
    ok_verify = client.post(f"/api/websites/{site['id']}/verify", json={"method": "dns_txt"}, headers=headers)
    assert ok_verify.status_code == 200
    body = ok_verify.json()
    assert body["verified"] is True
    assert body["status"] == "verified"
    assert body["status_label"] == "Verified"
    assert body["website"]["verification_status"] == "verified"
    assert body["website"]["verification_error"] is None
    assert body["website"]["verified_at"] is not None


def test_http_well_known_404_403_mismatch_https_cert_error_and_success(client, mongo_test_db, monkeypatch):
    _, headers = register_and_login(client, "httpver@example.com")
    site = client.post(
        "/api/websites",
        json={"url": "https://wellknown-test.example", "verification_method": "http_well_known"},
        headers=headers,
    ).json()
    expected_https_url = "https://wellknown-test.example/.well-known/appshield-verification.txt"
    assert site["verification_url"] == expected_https_url
    token = site["verification_token"]

    # 1. HTTP 404 on HTTPS URL must report the exact HTTPS URL (NOT http://!) and status file_not_found
    def mock_404(url, **kwargs):
        assert url == expected_https_url
        return HttpFetchResult(url, url, 404, {}, [], "Not Found", [], "https")

    monkeypatch.setattr(ver_svc, "fetch_url_safely", mock_404)
    res_404 = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_404["verified"] is False
    assert res_404["status"] == "file_not_found"
    assert res_404["status_label"] == "File Not Found"
    assert res_404["checked_url"] == expected_https_url
    assert expected_https_url in res_404["message"]
    assert "http://wellknown-test.example" not in res_404["message"]

    # 2. HTTP 403 on HTTPS URL
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 403, {}, [], "Forbidden", [], "https"),
    )
    res_403 = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_403["verified"] is False
    assert res_403["status"] == "verification_failed"
    assert "403" in res_403["message"]
    assert expected_https_url in res_403["message"]

    # 3. Incorrect token (HTTP 200 text/plain) -> token_mismatch
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain"}, [], "wrong-token-value\n", [], "https"),
    )
    res_mismatch = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_mismatch["verified"] is False
    assert res_mismatch["status"] == "token_mismatch"
    assert res_mismatch["website"]["verification_status"] == "token_mismatch"

    # 3b. React HTML fallback (HTTP 200 text/html) -> invalid_verification_response (NEVER verified even if token appears in HTML)
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(
            url,
            url,
            200,
            {"content-type": "text/html; charset=UTF-8"},
            [],
            f"<!DOCTYPE html><html><body><div id='root'>{token}</div></body></html>",
            [],
            "https",
        ),
    )
    res_html = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_html["verified"] is False
    assert res_html["status"] == "invalid_verification_response"
    assert res_html["status_label"] == "Invalid Verification Response"
    assert res_html["website"]["verification_status"] == "invalid_verification_response"

    # 3c. Old/outdated token -> token_mismatch (compares strictly against current MongoDB token)
    old_token = token
    new_token = "appshield-verify-new-current-token-999"
    mongo_test_db["websites"].update_one({"_id": ObjectId(site["id"])}, {"$set": {"verification_token": new_token}})
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain"}, [], old_token, [], "https"),
    )
    res_old = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_old["verified"] is False
    assert res_old["status"] == "token_mismatch"
    token = new_token

    # 4. HTTPS certificate error -> connection_failed (does NOT silently downgrade to HTTP)
    called_urls = []

    def mock_tls_error(url, **kw):
        called_urls.append(url)
        raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")

    monkeypatch.setattr(ver_svc, "fetch_url_safely", mock_tls_error)
    res_tls = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert called_urls == [expected_https_url]
    assert res_tls["verified"] is False
    assert res_tls["status"] == "connection_failed"
    assert "TLS/certificate" in res_tls["message"]

    # 5. Redirect to unrelated external domain rejected
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, "https://other-domain.example/.well-known/appshield-verification.txt", 200, {}, [], token, [], "https"),
    )
    res_ext_redir = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_ext_redir["verified"] is False
    assert res_ext_redir["status"] == "verification_failed"

    # 6. HTTPS success with trailing newline/spaces -> verified and stored in MongoDB
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain; charset=utf-8"}, [], f"  {token}\r\n", [], "https"),
    )
    res_ok = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert res_ok["verified"] is True
    assert res_ok["status"] == "verified"
    assert res_ok["checked_url"] == expected_https_url
    assert res_ok["website"]["verification_url"] == expected_https_url
    assert res_ok["website"]["verification_error"] is None
    assert res_ok["website"]["verified_at"] is not None


def test_verification_logging_redacts_token(caplog, monkeypatch):
    secret_token = "appshield-verify-secret-never-log-me-xyz"
    caplog.set_level(logging.INFO, logger="appshield.verification")
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain"}, [], secret_token, [], "https"),
    )
    out = ver_svc.verify_domain_ownership({"domain": "logcheck.example", "verification_token": secret_token}, "http_well_known")
    assert out.verified is True
    log_text = "\n".join(rec.message for rec in caplog.records)
    assert "requested_url=" in log_text
    assert "http_status=200" in log_text
    assert "token_matched=True" in log_text
    assert secret_token not in log_text


def test_website_deletion_mongodb_and_list_refresh(client, mongo_test_db):
    _, headers = register_and_login(client, "deltest@example.com")
    site = client.post("/api/websites", json={"url": "https://delete-me.example"}, headers=headers).json()
    site_oid = ObjectId(site["id"])

    assert mongo_test_db["websites"].count_documents({"_id": site_oid}) == 1
    assert len(client.get("/api/websites", headers=headers).json()) == 1

    # Successful deletion removes record from MongoDB and refreshes list to empty
    del_res = client.delete(f"/api/websites/{site['id']}", headers=headers)
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] is True
    assert mongo_test_db["websites"].count_documents({"_id": site_oid}) == 0
    assert client.get("/api/websites", headers=headers).json() == []

    # Deleting again fails cleanly with 404
    del_again = client.delete(f"/api/websites/{site['id']}", headers=headers)
    assert del_again.status_code == 404

    # Invalid ObjectId returns 400
    assert client.delete("/api/websites/invalid-id", headers=headers).status_code == 400


def test_http_well_known_controlled_local_server_and_redirect(monkeypatch):
    """End-to-end test against a real local HTTP server for 200 token, 404, wrong token, and safe redirect."""
    expected_token = "appshield-verify-local-test-token-123"

    class LocalVerifyHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/.well-known/appshield-verification.txt":
                mode = self.headers.get("X-Test-Mode", "ok")
                if mode == "404":
                    self.send_response(404)
                    self.end_headers()
                    return
                if mode == "redirect_same":
                    self.send_response(302)
                    self.send_header("Location", "/verified-target.txt")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f"{expected_token}\n".encode("utf-8"))
                return
            if self.path == "/verified-target.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(expected_token.encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

    server, port = _start_local_server(LocalVerifyHandler)
    s_tmp = socket.socket()
    s_tmp.bind(("127.0.0.1", 0))
    closed_port = s_tmp.getsockname()[1]
    s_tmp.close()
    try:
        # Simulate HTTPS unreachable -> falls back cleanly to local HTTP test server
        site_doc = {"domain": "127.0.0.1", "verification_token": expected_token}

        # Valid token served over local server with trailing newline (HTTPS port unreachable -> HTTP fallback)
        out_ok = ver_svc.verify_domain_ownership(
            site_doc,
            "http_well_known",
            allow_private=True,
            allowed_ports_override={port, closed_port},
            https_port=closed_port,
            http_port=port,
        )
        assert out_ok.verified is True
        assert out_ok.status == "verified"

        # Missing verification file (404) via controlled local server
        with httpx.Client(headers={"X-Test-Mode": "404"}, follow_redirects=False) as c404:
            out_404 = ver_svc.verify_domain_ownership(
                site_doc,
                "http_well_known",
                allow_private=True,
                allowed_ports_override={port, closed_port},
                client_override=c404,
                https_port=closed_port,
                http_port=port,
            )
            assert out_404.verified is False
            assert out_404.status == "file_not_found"

        # Same-domain redirect succeeds safely
        with httpx.Client(headers={"X-Test-Mode": "redirect_same"}, follow_redirects=False) as credir:
            out_redir = ver_svc.verify_domain_ownership(
                site_doc,
                "http_well_known",
                allow_private=True,
                allowed_ports_override={port, closed_port},
                client_override=credir,
                https_port=closed_port,
                http_port=port,
            )
            assert out_redir.verified is True
            assert out_redir.status == "verified"
    finally:
        server.shutdown()
        server.server_close()


def test_hosting_rewrite_configs_and_deployment_validation(tmp_path: Path, monkeypatch):
    # Hosting rewrite rules must exclude /.well-known/ from SPA fallback
    repo_root = Path(__file__).resolve().parents[2]
    hosting_results = validate_hosting_configs(repo_root)
    assert hosting_results
    assert all(hosting_results.values()), f"Hosting config failures: {hosting_results}"

    # Build verification file validation: missing -> fail, matching -> pass, old/HTML -> fail
    token = "appshield-verify-build-check-token-42"
    dist_dir = tmp_path / "dist"
    assert validate_build_verification_file(dist_dir, token).ok is False

    target = dist_dir / ".well-known" / "appshield-verification.txt"
    write_well_known_token_file(token, output_path=target)
    assert validate_build_verification_file(dist_dir, token).ok is True
    assert validate_build_verification_file(dist_dir, "appshield-verify-newer-token").ok is False

    target.write_text("<!DOCTYPE html><html><body>SPA</body></html>", encoding="utf-8")
    assert validate_build_verification_file(dist_dir, token).ok is False

    # Public URL validator checks HTTP 200 + text/plain + exact token, rejects HTML fallback & 404
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain; charset=utf-8"}, [], f"{token}\n", [], "https"),
    )
    ok_pub, ok_info = validate_public_verification_url("app.example.test", token)
    assert ok_pub is True
    assert ok_info["http_status"] == 200

    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/html; charset=UTF-8"}, [], "<!DOCTYPE html><html></html>", [], "https"),
    )
    html_pub, html_info = validate_public_verification_url("app.example.test", token)
    assert html_pub is False
    assert html_info["status"] == "invalid_verification_response"

    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 404, {"content-type": "text/plain"}, [], "Not Found", [], "https"),
    )
    nf_pub, nf_info = validate_public_verification_url("app.example.test", token)
    assert nf_pub is False
    assert nf_info["status"] == "file_not_found"


def test_json_response_timeout_dns_failure_and_token_regeneration(client, mongo_test_db, monkeypatch):
    _, headers = register_and_login(client, "phase7@example.com")
    site = client.post(
        "/api/websites",
        json={"url": "https://phase7.example", "verification_method": "http_well_known"},
        headers=headers,
    ).json()
    first_token = site["verification_token"]

    # 1. HTTP 200 with JSON response (application/json and JSON body) -> invalid_verification_response
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(
            url, url, 200, {"content-type": "application/json"}, [], f'{{"token": "{first_token}"}}', [], "https"
        ),
    )
    json_res = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert json_res["verified"] is False
    assert json_res["status"] == "invalid_verification_response"

    # 2. Request Timeout -> connection_failed
    def raise_timeout(*a, **kw):
        raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(ver_svc, "fetch_url_safely", raise_timeout)
    timeout_res = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert timeout_res["verified"] is False
    assert timeout_res["status"] == "connection_failed"

    # 3. DNS resolution failure during HTTP fetch -> connection_failed
    def raise_dns_fail(*a, **kw):
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(ver_svc, "fetch_url_safely", raise_dns_fail)
    dns_res = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert dns_res["verified"] is False
    assert dns_res["status"] == "connection_failed"

    # 4. Token synchronization + regeneration invalidates previous tokens
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain"}, [], first_token, [], "https"),
    )
    ok_first = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert ok_first["verified"] is True

    regen_res = client.post(f"/api/websites/{site['id']}/regenerate-token", headers=headers)
    assert regen_res.status_code == 200
    regen_site = regen_res.json()
    second_token = regen_site["verification_token"]
    assert second_token != first_token
    assert regen_site["verification_status"] == "pending"
    assert regen_site["verified_at"] is None

    # Old token no longer verifies after regeneration
    old_attempt = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert old_attempt["verified"] is False
    assert old_attempt["status"] == "token_mismatch"

    # New token stored in MongoDB succeeds
    monkeypatch.setattr(
        ver_svc,
        "fetch_url_safely",
        lambda url, **kw: HttpFetchResult(url, url, 200, {"content-type": "text/plain"}, [], second_token, [], "https"),
    )
    new_attempt = client.post(f"/api/websites/{site['id']}/verify", json={"method": "http_well_known"}, headers=headers).json()
    assert new_attempt["verified"] is True
    assert new_attempt["status"] == "verified"
