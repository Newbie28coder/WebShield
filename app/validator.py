"""URL validation module (SRS 3.1.1, FR-02 to FR-05; SRS 4.8; NFR-09, NFR-11).

This is the gatekeeper: nothing else in WebShield may send a request to a
target until validate_url() has said ok.
"""
import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048 
ALLOWED_SCHEMES = ("http", "https")

@dataclass
class ValidationResult:
    ok: bool
    message: str = ""
    url: str = "" # the cleaned URL, set when OK 
    ips: list = field(default_factory=list) # addresses the host resolved to 

def _fail(message):
    return ValidationResult(False, message)

def _blocked(ip, lab_mode):
    """True if this address must not be scanned."""
    # An IPv6 address can wrap an IPv4 one (::ffff:127.0.0.1); unwrap it first 
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # Never allowed, even in lab mode. 
    # Cloud metadata services live at 169.254.169.254, a link-local address
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved: 
        return True
    if lab_mode:
        return False # loopback and private ranges are fine in the lab mode
    return not ip.is_global # normal mode: public addresses only

def validate_url(url, lab_mode = False):
    url = (url or "").strip()
    if not url:
        return _fail("Please enter a URL.")

    # FR-02 / FR-03: format.
    if len(url) > MAX_URL_LENGTH or any(c.isspace() or ord(c) < 32 for c in url):
        return _fail("That is not a valid URL.")
    try: 
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port # raises ValueError for a bad port 
    except ValueError:
        return _fail("That is not a valid URL.")
    if not parts.scheme:
        return _fail("Start the address with http:// or https://.")
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        return _fail("Only http:// and https:// address can be scanned.")
    if not host:
        return _fail("That is not a valid URL.")
    if parts.username or parts.password:
        return _fail("Addresses that contain a username or password are not allowed.")

    # FR-04: resolve the name and check EVERY address it points to.
    default_port = 443 if parts.scheme.lower() == "https" else 80 
    try:
        infos = socket.getaddrinfo(host, port or default_port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return _fail("That website's address could not be found.")
    ips = sorted({info[4][0] for info in infos})
    for text in ips:
        ip = ipaddress.ip_address(text.split("%")[0]) # drop and IPv6 zone id
        if _blocked(ip, lab_mode):
            return _fail("That address points to a private or restricted network and cannot be scanned.")
        return ValidationResult(True, url=url, ips=ips)

def address_allowed(text, lab_mode=False):
    """Check one address, such as the one a connection really went to."""

    return not _blocked(
        ipaddress.ip_address(text.split("%")[0]),
        lab_mode
    )
