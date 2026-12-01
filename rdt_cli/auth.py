"""Authentication for Reddit CLI.

Strategy:
1. Try loading saved credential from ~/.config/rdt-cli/credential.json
2. Try extracting cookies from local browsers via browser-cookie3
3. No QR login — Reddit uses OAuth/cookie-based auth only
"""

from __future__ import annotations

import base64
import json
import logging
import shutil
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

from .constants import CONFIG_DIR, CREDENTIAL_FILE, REQUIRED_COOKIES

logger = logging.getLogger(__name__)

# Credential TTL: attempt refresh after 7 days
CREDENTIAL_TTL_DAYS = 7
_CREDENTIAL_TTL_SECONDS = CREDENTIAL_TTL_DAYS * 86400

# Warn (stderr) when the session expires within this many days
EXPIRY_WARNING_DAYS = 14


def session_expiry(cookies: dict[str, str]) -> float | None:
    """Return the `exp` (Unix time) of the `reddit_session` JWT, or None if unknown.

    The signature is not verified and the token is never logged or printed.
    """
    token = cookies.get("reddit_session")
    if not token:
        return None
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload)).get("exp")
        return float(exp) if exp is not None else None
    except (IndexError, ValueError, TypeError, AttributeError):
        return None


def format_expiry(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def expired_message(cred: Credential) -> str:
    """Actionable message for a credential whose session already expired."""
    where = "in the browser" if cred.source.startswith("browser") else "saved by rdt"
    when = f" on {format_expiry(cred.expires_at)}" if cred.expires_at else ""
    return (
        f"Reddit session {where} expired{when}: open reddit.com in Chrome, log in, "
        "wait a few seconds, then run `rdt login`"
    )


# ── Credential data class ───────────────────────────────────────────


class Credential:
    """Holds Reddit session cookies."""

    def __init__(
        self,
        cookies: dict[str, str],
        *,
        source: str = "unknown",
        username: str | None = None,
        modhash: str | None = None,
        saved_at: float | None = None,
        last_verified_at: float | None = None,
    ):
        self.cookies = cookies
        self.source = source
        self.username = username
        self.modhash = modhash
        self.saved_at = saved_at
        self.last_verified_at = last_verified_at

    @property
    def is_valid(self) -> bool:
        return bool(self.cookies)

    @property
    def expires_at(self) -> float | None:
        return session_expiry(self.cookies)

    @property
    def is_expired(self) -> bool:
        exp = self.expires_at
        return exp is not None and exp <= time.time()

    @property
    def days_left(self) -> float | None:
        exp = self.expires_at
        return None if exp is None else (exp - time.time()) / 86400

    def to_dict(self) -> dict[str, Any]:
        saved_at = self.saved_at or time.time()
        return {
            "cookies": self.cookies,
            "source": self.source,
            "username": self.username,
            "modhash": self.modhash,
            "saved_at": saved_at,
            "last_verified_at": self.last_verified_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Credential:
        return cls(
            cookies=data.get("cookies", {}),
            source=data.get("source", "saved"),
            username=data.get("username"),
            modhash=data.get("modhash"),
            saved_at=data.get("saved_at"),
            last_verified_at=data.get("last_verified_at"),
        )

    def as_cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())


# ── Persistence ─────────────────────────────────────────────────────


def save_credential(credential: Credential) -> None:
    """Save credential to disk with restricted permissions."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if credential.saved_at is None:
        credential.saved_at = time.time()
    CREDENTIAL_FILE.write_text(json.dumps(credential.to_dict(), indent=2, ensure_ascii=False))
    CREDENTIAL_FILE.chmod(0o600)


def load_credential() -> Credential | None:
    """Load saved credential with TTL-based auto-refresh."""
    if not CREDENTIAL_FILE.exists():
        return None
    try:
        data = json.loads(CREDENTIAL_FILE.read_text())
        cred = Credential.from_dict(data)
        if not cred.is_valid:
            return None

        # Auto-refresh from the browser if the session expired or the copy is stale
        saved_at = data.get("saved_at", 0)
        stale = bool(saved_at) and (time.time() - saved_at) > _CREDENTIAL_TTL_SECONDS
        if cred.is_expired or stale:
            logger.info("Credential expired or older than %d days, attempting browser refresh", CREDENTIAL_TTL_DAYS)
            fresh = extract_browser_credential()
            if fresh and not fresh.is_expired:
                logger.info("Auto-refreshed credential from browser")
                return fresh
            logger.warning("Cookie refresh failed or browser session expired; using existing cookies")

        return cred
    except (json.JSONDecodeError, KeyError):
        return None


def clear_credential() -> None:
    """Remove saved credential file."""
    if CREDENTIAL_FILE.exists():
        CREDENTIAL_FILE.unlink()


# ── Browser cookie extraction ───────────────────────────────────────


def extract_browser_credential() -> Credential | None:
    """Extract Reddit cookies from installed browsers.

    Uses subprocess to avoid SQLite lock when browser is running.
    """
    if shutil.which("uv"):
        cred = _extract_subprocess()
        if cred:
            return cred
    return _extract_direct()


def _extract_subprocess() -> Credential | None:
    """Extract via uv subprocess — avoids SQLite lock."""
    script = '''
import browser_cookie3, json
cookies = {}
for browser_fn in [browser_cookie3.chrome, browser_cookie3.firefox, browser_cookie3.edge, browser_cookie3.brave]:
    try:
        jar = browser_fn(domain_name=".reddit.com")
        for c in jar:
            cookies[c.name] = c.value
        if cookies:
            break
    except Exception:
        continue
if cookies:
    print(json.dumps(cookies))
'''
    try:
        result = subprocess.run(
            ["uv", "run", "--with", "browser-cookie3", "python3", "-c", script],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            cookies = json.loads(result.stdout.strip())
            if any(k in cookies for k in REQUIRED_COOKIES):
                cred = Credential(cookies=cookies, source="browser:subprocess")
                if not cred.is_expired:
                    save_credential(cred)
                return cred
    except Exception as e:
        logger.debug("Subprocess extraction failed: %s", e)
    return None


def _extract_direct() -> Credential | None:
    """Fallback direct extraction (may fail if browser is open)."""
    try:
        import browser_cookie3
    except ImportError:
        logger.warning("browser-cookie3 not available for direct extraction")
        return None

    for fn in [browser_cookie3.chrome, browser_cookie3.firefox, browser_cookie3.edge, browser_cookie3.brave]:
        try:
            jar = fn(domain_name=".reddit.com")
            cookies = {c.name: c.value for c in jar}
            if any(k in cookies for k in REQUIRED_COOKIES):
                cred = Credential(cookies=cookies, source=f"browser:{fn.__name__}")
                if not cred.is_expired:
                    save_credential(cred)
                return cred
        except Exception:
            continue
    return None


# ── Credential chain ────────────────────────────────────────────────


def get_credential() -> Credential | None:
    """Try saved → browser → return None.

    The returned credential may be expired (check `is_expired`) when no fresher one exists.
    """
    cred = load_credential()
    if cred:
        return cred
    cred = extract_browser_credential()
    if cred:
        return cred
    return None
