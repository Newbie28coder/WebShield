"""The fetcher: one request, every address checked, redirects followed safely (FR-06, NFR-09, NFR-10)."""
import pytest

from app import fetcher
from app.fetcher import FetchError, fetch_page

def test_fetch_returns_status_and_headers(target):
    page = fetch_page(target + "/secure", lab_mode=True, timeout=5)
    assert page.status_code == 200
    assert page.headers["x-frame-options"] == "DENY" # names are case-sensitive
    assert page.final_url == target + "/secure" and page.redirects == []

def test_redirects_are_followed(target):
    page = fetch_page(target + "/chain", lab_mode=True, timeout=5)
    assert page.final_url == target + "/secure"
    assert page.redirects == [target + "/redirect", target + "/secure"]

def test_set_cookie_lines_are_kept_for_step_5(target):
    page = fetch_page(target + "/cookies", lab_mode=True, timeout=5)
    assert len(page.set_cookies) == 2 

def test_normal_mode_refuses_the_local_target(target):
    with pytest.raises(FetchError) as err:
        fetch_page(target + "/bare", lab_mode=False, timeout=5)
    assert "cannot be scanned" in str(err.value)

@pytest.mark.parametrize("path", ["/to-metadata", "/to-file"])
def test_a_redirect_cannot_reach_a_forbidden_address(target, path):
    # Lab mode allows 127.0.0.1 but still refuse the redirect's destination.
    with pytest.raises(FetchError) as err:
        fetch_page(target + path, lab_mode=True, timeout=5)
    assert "redirected to an address that cannot be scanned" in str(err.value)

def test_a_redirect_loop_stops(target):
    with pytest.raises(FetchError) as err:
        fetch_page(target + "/loop", lab_mode=True, timeout=5)
    assert "too many times" in str(err.value)

def test_a_slow_site_times_out(target):
    with pytest.raises(FetchError) as err:
        fetch_page(target + "/slow", lab_mode=True, timeout=0.5)
    assert "too long" in str(err.value)

def test_a_closed_port_is_reported_plainly():
    with pytest.raises(FetchError) as err:
        fetch_page("http://127.0.0.1:1/", lab_mode=True, timeout=10)
    assert "could not be reached" in str(err.value)

def test_the_connected_address_is_checked_too(target, monkeypatch):
    # Pretend DNS changed between validation and connection (DNS rebinding)
    monkeypatch.setattr(fetcher, "_peer_address", lambda response: "169.254.169.254")
    with pytest.raises(FetchError) as err:
        fetch_page(target + "/bare", lab_mode=True, timeout=2)
    assert "connection went to an address" in str(err.value)

def test_the_connected_address_can_really_be_read(target):
    class Spy:
        seen = None
    real = fetcher._peer_address

    def spy(response):
        Spy.seen = real(response)
        return Spy.seen

    fetcher._peer_address = spy
    try:
        fetch_page(target + "/bare", lab_mode=True, timeout=5)
    finally:
        fetcher._peer_address = real
    assert Spy.seen == "127.0.0.1"

def test_an_unreadable_connected_address_stops_the_scan(target, monkeypatch):
    monkeypatch.setattr(fetcher, "_peer_address", lambda response: None)

    with pytest.raises(FetchError) as err:
        fetch_page(target + "/bare", lab_mode=True, timeout=5)

    assert "connected address could not be verified" in str(err.value)
