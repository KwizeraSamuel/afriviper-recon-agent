"""Security hardening helpers for Afriviper's Streamlit portal.

Scanner connections go to an address that has just been validated as public
(the hostname is used only for TLS and the Host header), so a DNS answer that
changes after validation (DNS rebinding) cannot redirect them.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import time
from urllib.parse import urljoin, urlparse

import certifi
import requests
import urllib3

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
USER_AGENT = {"User-Agent": "Afriviper-Posture-Check/2.1"}


def normalize_domain(value: str) -> str:
    """Accept a bare DNS hostname or origin URL; reject credentials and URL tricks."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError("Enter a domain name.")
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP or HTTPS domain inputs are accepted.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are not allowed in a domain input.")
    if parsed.port not in (None, 80, 443):
        raise ValueError("Custom ports are not allowed.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Enter only a domain name, without a path, query or fragment.")
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The domain name is not valid IDNA.") from exc
    if not DOMAIN_RE.fullmatch(host):
        raise ValueError(f"Not a valid public DNS hostname: {host or raw}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("IP address targets are not accepted; enter an authorised domain name.")


class NoAddress(ValueError):
    """The name has no A or AAAA record (for example a mail-only domain)."""


def resolve_public_addresses(host: str, port: int) -> tuple[str, ...]:
    """Require every returned A/AAAA address to be globally routable."""
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NoAddress(f"Could not resolve {host}.") from exc
    addresses = sorted({record[4][0].split("%", 1)[0] for record in records})
    if not addresses:
        raise NoAddress(f"No address records found for {host}.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
            raise ValueError(f"{host} resolves to a non-public address.")
    return tuple(addresses)


def assert_public_host(host: str, port: int = 443) -> None:
    resolve_public_addresses(host, port)


def connect_public(host: str, port: int, timeout: float = 8) -> socket.socket:
    """Open a TCP connection to a validated public address of the host."""
    error: OSError | None = None
    # IPv4 first: many hosting platforms have no outbound IPv6.
    for address in sorted(resolve_public_addresses(host, port), key=lambda a: ":" in a):
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            error = exc
    raise error


class Response:
    """Status and headers only. The body is never read."""

    def __init__(self, url: str, status: int, headers, closer):
        self.url, self.status_code = url, status
        self.headers = requests.structures.CaseInsensitiveDict(headers)
        self._closer = closer

    @property
    def is_redirect(self) -> bool:
        return self.status_code in (301, 302, 303, 307, 308) and "location" in self.headers

    def close(self) -> None:
        self._closer()


CA_BUNDLE = certifi.where()


def _fetch(url: str, host: str, port: int, secure: bool) -> Response:
    addresses = sorted(resolve_public_addresses(host, port), key=lambda a: ":" in a)
    parsed = urlparse(url)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    error = None
    for address in addresses:
        options = {"timeout": urllib3.Timeout(connect=4, read=8), "retries": False}
        if secure:
            pool = urllib3.HTTPSConnectionPool(
                address, port, server_hostname=host, assert_hostname=host,
                cert_reqs="CERT_REQUIRED", ca_certs=CA_BUNDLE, **options)
        else:
            pool = urllib3.HTTPConnectionPool(address, port, **options)
        try:
            raw = pool.urlopen("GET", path, headers={**USER_AGENT, "Host": host},
                               redirect=False, preload_content=False)
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            pool.close()
            error = exc
            continue

        def closer(raw=raw, pool=pool):
            raw.close()
            pool.close()

        return Response(url, raw.status, raw.headers, closer)
    raise requests.ConnectionError(f"Could not connect to {host}: {type(error).__name__}")


def safe_get(url: str, max_redirects: int = 5) -> Response:
    """Fetch response headers, revalidating every redirect.

    The caller must close the returned response.
    """
    current = url
    for _ in range(max_redirects + 1):
        parsed = urlparse(current)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Unsupported redirect destination.")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Credentials in redirect destinations are not allowed.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in (80, 443):
            raise ValueError("Redirects to custom ports are not allowed.")
        response = _fetch(current, parsed.hostname, port, parsed.scheme == "https")
        if not response.is_redirect:
            return response
        response.close()
        current = urljoin(current, response.headers["location"])
    raise ValueError("Too many redirects.")


def make_password_hash(password: str, iterations: int = 310_000) -> str:
    """Create a PBKDF2-SHA256 password hash for a consultant PIN/passphrase."""
    if len(password) < 12:
        raise ValueError("Use a consultant passphrase of at least 12 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        rounds_i = int(rounds)
        if rounds_i < 100_000 or rounds_i > 2_000_000:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds_i)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def ownership_code(domain: str, email: str, secret: str) -> str:
    if not secret or len(secret) < 32:
        raise RuntimeError("DOMAIN_VERIFICATION_SECRET must be configured with at least 32 characters.")
    message = f"afriviper-domain-verification-v2|{domain.lower()}|{email.strip().lower()}".encode()
    digest = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return "afriviper-verify-v2=" + digest


# ------------------------------------------------------------------- accounts
ROLES = ("owner", "analyst")
# Compared against when a username does not exist, so both cases take as long.
_DUMMY_HASH = "pbkdf2_sha256$310000$" + "00" * 16 + "$" + "00" * 32


def authenticate(username: str, password: str, accounts: dict) -> str | None:
    """Return the account's role, or None. `accounts` maps name to hash and role."""
    account = accounts.get((username or "").strip().lower())
    stored = account["password_hash"] if account else _DUMMY_HASH
    if verify_password(password, stored) and account and account.get("role") in ROLES:
        return account["role"]
    return None


IDLE_LIMIT, SESSION_LIMIT = 30 * 60, 8 * 3600


def session_expired(signed_in_at: float, last_seen_at: float, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return now - last_seen_at > IDLE_LIMIT or now - signed_in_at > SESSION_LIMIT


# ------------------------------------------------------------------- outputs
def webhook_allowed(url: str) -> bool:
    """HTTPS to a public host on the standard port, with no embedded credentials."""
    try:
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            return False
        if parsed.port not in (None, 443):
            return False
        resolve_public_addresses(parsed.hostname, 443)
    except ValueError:
        return False
    return True


_LINK = re.compile(r"(?:https?://|www\.)[^\s<>()\[\]]+|[\w.+-]+@[\w-]+\.[\w.-]+", re.I)
_ACCUSATION = re.compile(r"\b(breached|hacked|compromised|illegal|unlawful|guilty)\b", re.I)


def ai_text_problem(text: str, score: int, allowed: tuple, limit: int) -> str | None:
    """Why model-written text must not be used, or None. A filter, not a fact check."""
    if not text:
        return "no text"
    if len(text) > limit:
        return "text too long"
    permitted = [a.lower() for a in allowed if a]
    for link in _LINK.findall(text):
        cleaned = link.lower().rstrip(".,;:!?/")
        bare = re.sub(r"^(https?://)?(www\.)?", "", cleaned)
        if not any(bare == re.sub(r"^(https?://)?(www\.)?", "", a).rstrip("/") for a in permitted):
            return "unexpected link or address"
    if _ACCUSATION.search(text):
        return "unsupported accusation"
    if any(int(n) != score for n in re.findall(r"\b(\d{1,3})\s*/\s*100\b", text)):
        return "wrong score"
    return None
