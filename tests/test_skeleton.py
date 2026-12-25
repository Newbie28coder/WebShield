from app import create_app
from app import service


def client(lab = False):
    return create_app({"TESTING": True, "LAB_MODE": lab}).test_client()


def test_home_page_has_form():
    r = client().get("/")
    assert r.status_code == 200
    assert b"<form" in r.data


def test_health():
    assert client().get("/health").get_json() == {"status": "ok"}


def test_empty_url_is_an_error():
    r = client().post("/scan", data={"url": "   "})
    assert b"Please enter a URL." in r.data


def test_valid_url_completes_with_no_findings_yet():
    r = client(lab = True).post("/scan", data={"url": "http://127.0.0.1:5001/bare"})
    assert b"completed" in r.data
    assert b"No findings yet" in r.data


def test_user_input_is_escaped():
    r = client().post("/scan", data={"url": "<script>alert(1)</script>"})
    assert b"<script>alert(1)" not in r.data


def test_one_failing_module_does_not_stop_the_others(monkeypatch):
    def broken(url, timeout):
        raise RuntimeError("boom")

    monkeypatch.setattr(service, "SCANNERS", [
        ("security headers", broken),
        ("cookies", lambda url, timeout: []),
    ])
    r = client(lab = True).post("/scan", data={"url": "http://127.0.0.1:5001/bare"})
    assert b"The security headers check could not run." in r.data
    assert b"completed" in r.data
    assert b"boom" not in r.data