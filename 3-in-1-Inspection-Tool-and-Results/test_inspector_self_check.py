from unittest.mock import MagicMock, patch

from pysec_hybrid_inspector_v2 import PySecHybridInspectorV2


def _make_response(status_code: int, text: str = "", headers: dict | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = headers or {}
    return resp


def test_vulnerable_target_detected() -> None:
    inspector = PySecHybridInspectorV2(target_url="http://localhost:3000")

    def fake_get(url, timeout):
        # 缺少 CSP / X-Frame-Options / X-Content-Type-Options 且帶有 *
        return _make_response(
            200,
            text="<html>Juice Shop</html>",
            headers={"Access-Control-Allow-Origin": "*"},
        )

    def fake_post(url, json=None, data=None, headers=None, timeout=5):
        if "/rest/user/login" in url:
            return _make_response(500, text="SQLITE_ERROR: near '1': syntax error")
        return _make_response(200, text="Authorized without auth")

    with patch.object(inspector.session, "get", side_effect=fake_get), patch.object(
        inspector.session, "post", side_effect=fake_post
    ):
        report = inspector.run_all()
        assert report["metrics"]["vulnerable_count"] >= 3
        print("[PASS] Vulnerable scenario correctly flagged:", report["metrics"])


def test_boolean_sqli_auth_bypass_detected() -> None:
    """驗證 V2.1 修復 V2 漏報：HTTP 200 + JWT 認證繞過必須標記為 Vulnerable (Direct)。"""
    inspector = PySecHybridInspectorV2(target_url="http://localhost:3000")

    def fake_post(url, json=None, data=None, headers=None, timeout=5):
        if json and json.get("email") == "' OR 1=1--":
            return _make_response(
                200,
                text='{"authentication":{"token":"eyJhbGciOiJSUzI1NiJ9.mock_lab_token","umail":"admin@juice-sh.op"}}',
            )
        return _make_response(401, text='{"error":"Invalid email or password."}')

    with patch.object(inspector.session, "post", side_effect=fake_post):
        findings = inspector.tool2_active_sqli_probe()
        assert findings[0].status == "Vulnerable"
        assert findings[0].confidence == "Direct"
        assert findings[1].status == "Secure"
        print("[PASS] Boolean-based SQLi auth bypass caught (V2.1):", findings[0].summary)


def test_hardened_target_passes() -> None:
    inspector = PySecHybridInspectorV2(target_url="http://localhost:5000")

    hardened_headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Allow-Origin": "http://localhost:5000",
    }

    def fake_get(url, timeout):
        return _make_response(200, text="OK", headers=hardened_headers)

    def fake_post(url, json=None, data=None, headers=None, timeout=5):
        if "/rest/user/login" in url:
            return _make_response(401, text='{"error":"Invalid credentials"}')
        return _make_response(503, text='{"error":"Service Unavailable"}')

    with patch.object(inspector.session, "get", side_effect=fake_get), patch.object(
        inspector.session, "post", side_effect=fake_post
    ):
        report = inspector.run_all(
            header_path="/",
            sqli_endpoint="/rest/user/login",
            resilience_endpoint="/api/protected",
        )
        assert report["metrics"]["vulnerable_count"] == 0
        assert report["metrics"]["secure_count"] == report["metrics"]["total_findings"]
        print("[PASS] Hardened scenario cleanly verified as Secure:", report["metrics"])


if __name__ == "__main__":
    test_vulnerable_target_detected()
    test_boolean_sqli_auth_bypass_detected()
    test_hardened_target_passes()
