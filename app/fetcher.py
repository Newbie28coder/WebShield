
"""The one place WebShield talks to a target (SRS 3.1.2, FR-06; NFR-09, NFR-10, NFR-13).

The page is fetched once. Every address is validated before the request,
again for every redirect, and the connected address is checked as well.
"""

from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests
from requests.structures import CaseInsensitiveDict

from .validator import address_allowed, validate_url

MAX_REDIRECTS = 5
REDIRECT_CODES = (301, 302, 303, 307, 308)
USER_AGENT = "WebShield/1.0 (student security scanner)"


class FetchError(Exception):
    """The message is written for the user, so it is safe to show."""


@dataclass
class Page:
    url: str
    final_url: str
    status_code: int
    headers: CaseInsensitiveDict
    set_cookies: list = field(default_factory=list)
    redirects: list = field(default_factory=list)


def _peer_address(response):
    """Return the actual connected IP address, or None if unavailable."""

    try:
        raw = response.raw

        # Preferred method for modern urllib3 versions.
        connection = getattr(raw, "_connection", None)
        sock = getattr(connection, "sock", None)

        # Fallback for alternative Requests/urllib3 socket layouts.
        if sock is None:
            fp = getattr(raw, "_fp", None)
            inner_fp = getattr(fp, "fp", None)
            raw_socket = getattr(inner_fp, "raw", None)
            sock = getattr(raw_socket, "_sock", None)

        if sock is None:
            return None

        peer = sock.getpeername()

        if isinstance(peer, tuple):
            return peer[0]

        return None

    except (AttributeError, OSError, TypeError, IndexError):
        return None


def fetch_page(url, lab_mode=False, timeout=5):
    session = requests.Session()
    session.trust_env = False

    current = url
    redirects = []

    try:
        for hop in range(MAX_REDIRECTS + 1):

            # Validate the URL before every request.
            check = validate_url(current, lab_mode)

            if not check.ok:
                if hop == 0:
                    raise FetchError(check.message)

                raise FetchError(
                    "The site redirected to an address that cannot be scanned."
                )

            try:
                response = session.get(
                    current,
                    timeout=timeout,
                    allow_redirects=False,
                    stream=True,
                    headers={"User-Agent": USER_AGENT},
                )

            except requests.exceptions.SSLError:
                raise FetchError(
                    "A secure connection to that site could not be made. "
                    "Its certificate may be invalid."
                ) from None

            except requests.exceptions.Timeout:
                raise FetchError(
                    "The site took too long to respond."
                ) from None

            except requests.exceptions.ConnectionError:
                raise FetchError(
                    "The website could not be reached."
                ) from None

            try:
                # Check the actual address used by the connection.
                peer = _peer_address(response)

                if peer is not None and not address_allowed(peer, lab_mode):
                    raise FetchError("The connection went to an address that cannot be scanned.")

                if peer is None and response.status_code not in REDIRECT_CODES:
                    raise FetchError("The connected address could not be verified. The scan was stopped.")

                # Handle redirects manually so each destination is validated.
                if (
                    response.status_code in REDIRECT_CODES
                    and "Location" in response.headers
                ):
                    current = urljoin(
                        current,
                        response.headers["Location"]
                    )
                    redirects.append(current)
                    continue

                return Page(
                    url=url,
                    final_url=current,
                    status_code=response.status_code,
                    headers=CaseInsensitiveDict(response.headers),
                    set_cookies=response.raw.headers.getlist("Set-Cookie"),
                    redirects=redirects,
                )

            finally:
                response.close()

        raise FetchError("The site redirected too many times.")

    finally:
        session.close()
