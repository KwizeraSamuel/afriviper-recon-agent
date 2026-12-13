"""Security hardening helpers for Afriviper's Streamlit portal.

Important deployment note:
Application-level DNS checks reduce SSRF risk but cannot fully eliminate DNS
rebinding between validation and socket connection. Enforce outbound network
egress restrictions at the hosting/network layer as documented in README.md.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
from urllib.parse import urljoin, urlparse

import requests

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


def resolve_public_addresses(host: str, port: int) -> tuple[str, ...]:
    """Require every returned A/AAAA address to be globally routable."""
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve {host}.") from exc
    addresses = sorted({record[4][0].split("%", 1)[0] for record in records})
    if not addresses:
        raise ValueError(f"No address records found for {host}.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global or ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
            raise ValueError(f"{host} resolves to a non-public address.")
    return tuple(addresses)


def assert_public_host(host: str, port: int = 443) -> None:
    resolve_public_addresses(host, port)


def safe_get(url: str, max_redirects: int = 5) -> requests.Response:
    """Fetch response headers without following redirects automatically.

    Every redirect is parsed and revalidated. The response body is not consumed.
    The caller must close the returned response after reading status/headers.
    """
    current = url
    session = requests.Session()
    session.trust_env = False  # Ignore ambient HTTP(S)_PROXY settings.
    try:
        for _ in range(max_redirects + 1):
            parsed = urlparse(current)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Unsupported redirect destination.")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Credentials in redirect destinations are not allowed.")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if port not in (80, 443):
                raise ValueError("Redirects to custom ports are not allowed.")
            resolve_public_addresses(parsed.hostname, port)
            response = session.get(
                current,
                timeout=(4, 8),
                headers=USER_AGENT,
                allow_redirects=False,
                stream=True,
                verify=True,
            )
            if response.is_redirect:
                location = response.headers.get("Location")
                response.close()
                if not location:
                    raise ValueError("Redirect response did not include a Location header.")
                current = urljoin(current, location)
                continue
            return response
        raise ValueError("Too many redirects.")
    finally:
        session.close()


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
