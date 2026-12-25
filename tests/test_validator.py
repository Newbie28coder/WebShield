import pytest

from app import validator
from app.validator import validate_url
from tests.test_skeleton import client

PUBLIC = "93.184.216.34"

def fake_dns(*addresses):
    """Stand-in for DNS so tests need no network"""
    def fake(host, port, type=0, **kwargs):
        return [(2, 1, 6, "", (a, port)) for a in addresses]
    return fake 


# TC-01: valid URLs are accepted 
@pytest.mark.parametrize("url", [
    "http://93.184.216.34",
    "http://93.184.216.34/path?q=1",
    "http://93.184.216.34:8080/",
])
def test_tc01_valid_urls_are_accepted(url):
    assert validate_url(url).ok 

def test_tc01_hostname_that_resolves_to_a_public_address(monkeypatch):
    monkeypatch.setattr(validator.socket, "getaddrinfo", fake_dns(PUBLIC))
    result = validate_url("https://example.test")
    assert result.ok and result.ips == [PUBLIC]

# TC-02: invalid URLs are rejected with a message 
@pytest.mark.parametrize("url", [
    "", "  ", "not a url", "example.com", 
    "http://", "http:///path", "http://exa mple.com",
    "http://user:pass@93.184.216.34", "http://93.184.216.34:99999",
    "http://93.184.216.34:abc", "http://" + "a" * 3000,
])
def test_tc02_invalid_urls_are_rejected(url):
    result = validate_url(url)
    assert not result.ok and result.message

# TC-03: unsupported schemes are rejected 
@pytest.mark.parametrize("url", [
    "ftp://93.184.216.34/file", "file:///etc/passwd", "javascript:alert(1)", "gopher://93.184.216.34",
    "data:text/html,hi"
])
def test_tc03_unsupported_schemes_are_rejected(url):
    result = validate_url(url)
    assert not result.ok and "http" in result.message

# TC-04: private and loopback targets are blocked in normal mode 
@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://localhost", "http://10.0.0.5",
    "http://192.168.1.1", "http://172.16.0.1", "http://100.64.0.1",
    "http://169.254.169.254/latest/meta-data", "http://[::1]/",
    "http://0.0.0.0", "http://2130706433", "http://0x7f.0.0.1",
    "http://[::ffff:127.0.0.1]/",
])
def test_tc04_private_and_loopback_are_blocked(url):
    assert not validate_url(url).ok 


def test_tc04_name_that_resolves_to_a_private_address_is_blocked(monkeypatch):
    monkeypatch.setattr(validator.socket, "getaddrinfo", fake_dns("10.0.0.5"))
    assert not validate_url("http://innocent-looking.test").ok 

def test_tc04_one_bad_address_blocks_the_whole_name(monkeypatch):
    monkeypatch.setattr(validator.socket, "getaddrinfo", fake_dns(PUBLIC, "127.0.0.1"))
    assert not validate_url("http://mixed.test").ok 

# FR-04 exception: lab mode, and what it must never allow 
def test_lab_mode_allows_loopback_and_private():
    assert validate_url("http://127.0.0.1:5001/bare", lab_mode = True).ok
    assert validate_url("http://192.168.1.1", lab_mode = True).ok 

@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data", "http://0.0.0.0", "http://[fe80::1]/",
])
def test_lab_mode_still_blocks_link_local_and_unspecified(url):
    assert not validate_url(url, lab_mode=True).ok 

# TC-05: a valid authorized target starts a scan (through the real app)
def test_tc05_scan_starts_on_an_authorized_target():
    r = client(lab = True).post("/scan", data = {"url": "http://127.0.0.1:5001/bare"})
    assert b"completed" in r.data

def test_normal_mode_blocks_the_same_target_through_the_app():
    r = client(lab = False).post("/scan", data = {"url": "http://127.0.0.1:5001/bare"})
    assert b"cannot be scanned" in r.data and b"completed" not in r.data
