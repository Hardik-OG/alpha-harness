"""Private cloud access shared by HTTP and WebSocket entry points.

The public repository contains no access credentials. In cloud mode, both values must be
provided as runtime secrets by the hosting platform. Local desktop installs remain unchanged.
"""

import base64
import binascii
import contextlib
import hashlib
import hmac
import html
import json
import os
import secrets
import threading
import time
from collections import deque
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

ACCESS_COOKIE_NAME = "ah_access"
SESSION_TTL_SECONDS = 7 * 24 * 3600
SALT_FILE_NAME = ".access_salt"
MAX_FAILED_PER_IP = 5
IP_WINDOW_SECONDS = 60.0
BASE_LOCKOUT_SECONDS = 60.0
MAX_LOCKOUT_SECONDS = 900.0
MAX_FAILED_GLOBAL = 25
GLOBAL_WINDOW_SECONDS = 60.0
GLOBAL_LOCKOUT_SECONDS = 60.0


def cloud_mode() -> bool:
    """Whether this process is running as a hosted service."""
    return os.environ.get("ALPHA_HARNESS_CLOUD", "").lower() in {"1", "true", "yes"} or bool(
        os.environ.get("RENDER")
    )


def access_credentials() -> tuple[str, str] | None:
    """Read the private website credentials, failing closed in cloud mode."""
    username = os.environ.get("ALPHA_HARNESS_ACCESS_USERNAME", "")
    password = os.environ.get("ALPHA_HARNESS_ACCESS_PASSWORD", "")
    if username and password:
        if ":" in username:
            raise RuntimeError("ALPHA_HARNESS_ACCESS_USERNAME must not contain a colon.")
        return username, password
    if cloud_mode():
        raise RuntimeError(
            "Private access is enabled but ALPHA_HARNESS_ACCESS_USERNAME and "
            "ALPHA_HARNESS_ACCESS_PASSWORD are not both configured."
        )
    return None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _load_or_create_salt(data_dir: Path | None) -> bytes:
    """Return a deployment-persistent random salt when ``data_dir`` exists or can be created."""
    if data_dir is None:
        return b"alpha-harness-stateless-salt-v1"
    salt_path = data_dir / SALT_FILE_NAME
    try:
        existing = salt_path.read_bytes()
        if len(existing) == 32:
            return existing
    except FileNotFoundError:
        pass
    except OSError:
        return b"alpha-harness-stateless-salt-v1"

    try:
        data_dir.mkdir(mode=0o777 if os.name == "nt" else 0o700, parents=True, exist_ok=True)
        salt = secrets.token_bytes(32)
        tmp = salt_path.with_name(f".{SALT_FILE_NAME}.{secrets.token_hex(8)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(salt)
            fh.flush()
        try:
            os.link(tmp, salt_path)
            return salt
        except FileExistsError:
            return salt_path.read_bytes()
        finally:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
    except OSError:
        return b"alpha-harness-stateless-salt-v1"


def _signing_key(username: str, password: str, data_dir: Path | None = None) -> bytes:
    """Derive a session-signing key bound to both credentials and an optional secret/salt.

    Changing ``ALPHA_HARNESS_ACCESS_USERNAME`` or ``ALPHA_HARNESS_ACCESS_PASSWORD``
    immediately invalidates all previously issued session cookies.
    """
    explicit = os.environ.get("ALPHA_HARNESS_SESSION_SECRET", "")
    salt = explicit.encode("utf-8") if explicit else _load_or_create_salt(data_dir)
    return hmac.new(
        password.encode("utf-8"),
        b"alpha-harness-session-v1:" + username.encode("utf-8") + b":" + salt,
        hashlib.sha256,
    ).digest()


def issue_session_token(
    username: str,
    password: str,
    *,
    data_dir: Path | None = None,
    ttl_seconds: int = SESSION_TTL_SECONDS,
    now: int | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed session cookie token."""
    issued = int(time.time()) if now is None else now
    payload = json.dumps(
        {
            "u": username,
            "iat": issued,
            "exp": issued + ttl_seconds,
            "n": secrets.token_hex(8),
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    body = _b64u_encode(payload)
    key = _signing_key(username, password, data_dir)
    sig = _b64u_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_session_token(
    token: str,
    credentials: tuple[str, str],
    *,
    data_dir: Path | None = None,
    now: int | None = None,
) -> bool:
    """Verify a signed session cookie token in constant time."""
    if not token or "." not in token:
        return False
    body, sep, sig = token.partition(".")
    if not sep or not body or not sig or "." in sig:
        return False
    expected_user, expected_password = credentials
    key = _signing_key(expected_user, expected_password, data_dir)
    expected_sig = _b64u_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected_sig):
        return False
    try:
        claims = json.loads(_b64u_decode(body).decode("utf-8"))
    except binascii.Error, UnicodeDecodeError, ValueError:
        return False
    if not isinstance(claims, dict):
        return False
    user = claims.get("u")
    exp = claims.get("exp")
    if not isinstance(user, str) or not isinstance(exp, int):
        return False
    current = int(time.time()) if now is None else now
    return hmac.compare_digest(user, expected_user) and exp > current


def verify_credentials(username: str, password: str) -> bool:
    """Constant-time verification of a submitted username and password."""
    credentials = access_credentials()
    if credentials is None:
        return True
    expected_user, expected_password = credentials
    return hmac.compare_digest(username, expected_user) and hmac.compare_digest(
        password, expected_password
    )


def authorized_basic(headers: Mapping[str, str], credentials: tuple[str, str]) -> bool:
    """Validate an HTTP Basic Authorization header without logging its contents."""
    raw = headers.get("authorization", "")
    scheme, separator, token = raw.partition(" ")
    if not separator or scheme.lower() != "basic" or not token:
        return False
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
    except binascii.Error, UnicodeDecodeError, ValueError:
        return False
    username, separator, password = decoded.partition(":")
    if not separator:
        return False
    expected_user, expected_password = credentials
    return hmac.compare_digest(username, expected_user) and hmac.compare_digest(
        password, expected_password
    )


def authorized(
    headers: Mapping[str, str],
    *,
    cookies: Mapping[str, str] | None = None,
    data_dir: Path | None = None,
) -> bool:
    """Validate either a signed session cookie or HTTP Basic Authorization."""
    credentials = access_credentials()
    if credentials is None:
        return True
    if cookies is not None:
        cookie_token = cookies.get(ACCESS_COOKIE_NAME, "")
        if cookie_token and verify_session_token(cookie_token, credentials, data_dir=data_dir):
            return True
    return authorized_basic(headers, credentials)


class LoginRateLimiter:
    """In-memory sliding-window and exponential-backoff brute-force guard."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_failures: dict[str, deque[float]] = {}
        self._ip_lockout_until: dict[str, tuple[float, int]] = {}
        self._global_failures: deque[float] = deque()
        self._global_lockout_until: float = 0.0

    def check(self, client_key: str, *, now: float | None = None) -> int | None:
        """Return Retry-After seconds if blocked, else ``None``."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            remaining = 0.0
            if self._global_lockout_until > ts:
                remaining = max(remaining, self._global_lockout_until - ts)
            locked = self._ip_lockout_until.get(client_key)
            if locked and locked[0] > ts:
                remaining = max(remaining, locked[0] - ts)
            return max(1, int(remaining + 0.999)) if remaining > 0 else None

    def record_failure(self, client_key: str, *, now: float | None = None) -> int | None:
        """Record one failed auth attempt and return Retry-After seconds if now locked."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            while self._global_failures and ts - self._global_failures[0] > GLOBAL_WINDOW_SECONDS:
                self._global_failures.popleft()
            self._global_failures.append(ts)
            if len(self._global_failures) >= MAX_FAILED_GLOBAL:
                self._global_lockout_until = max(
                    self._global_lockout_until, ts + GLOBAL_LOCKOUT_SECONDS
                )

            bucket = self._ip_failures.setdefault(client_key, deque())
            while bucket and ts - bucket[0] > IP_WINDOW_SECONDS:
                bucket.popleft()
            bucket.append(ts)
            if len(bucket) >= MAX_FAILED_PER_IP:
                _, strikes = self._ip_lockout_until.get(client_key, (0.0, 0))
                strikes += 1
                duration = min(BASE_LOCKOUT_SECONDS * (2 ** (strikes - 1)), MAX_LOCKOUT_SECONDS)
                self._ip_lockout_until[client_key] = (ts + duration, strikes)
                bucket.clear()

            remaining = 0.0
            if self._global_lockout_until > ts:
                remaining = max(remaining, self._global_lockout_until - ts)
            locked = self._ip_lockout_until.get(client_key)
            if locked and locked[0] > ts:
                remaining = max(remaining, locked[0] - ts)
            return max(1, int(remaining + 0.999)) if remaining > 0 else None

    def reset(self, client_key: str) -> None:
        with self._lock:
            self._ip_failures.pop(client_key, None)
            self._ip_lockout_until.pop(client_key, None)


def is_https_request(headers: Mapping[str, str], scheme: str) -> bool:
    """Whether the client reached the service over TLS (directly or via Render's proxy)."""
    proto = headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    if proto:
        return proto in {"https", "wss"}
    return scheme.lower() in {"https", "wss"}


def allowed_hosts() -> list[str]:
    """Local development hosts plus explicitly configured and Render-assigned hosts."""
    hosts = {"localhost", "127.0.0.1"}
    raw = os.environ.get("ALPHA_HARNESS_ALLOWED_HOSTS", "")
    hosts.update(item.strip() for item in raw.split(",") if item.strip())
    if hostname := os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        hosts.add(hostname.strip())
    return sorted(hosts)


def allowed_origins() -> frozenset[str]:
    """Browser origins accepted by the telemetry WebSocket."""
    origins = {"http://localhost:5173", "http://127.0.0.1:5173"}
    raw = os.environ.get("ALPHA_HARNESS_ALLOWED_ORIGINS", "")
    origins.update(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    if hostname := os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        origins.add(f"https://{hostname.strip()}")
    return frozenset(origins)


def ws_origin_allowed(headers: Mapping[str, str], scheme: str) -> bool:
    """Whether a WebSocket handshake's Origin matches an explicit or same-host origin."""
    origin = (headers.get("origin") or "").rstrip("/")
    if not origin:
        return False
    if origin in allowed_origins():
        return True
    host = headers.get("host", "").strip()
    if not host:
        return False
    hostname = host.split(":", 1)[0]
    if hostname not in allowed_hosts():
        return False
    if is_https_request(headers, scheme):
        return origin == f"https://{host}"
    return not cloud_mode() and origin == f"http://{host}"


def login_page_html(nonce: str, *, notice: str | None = None) -> str:
    """Self-contained private access gate rendered on unauthenticated browser navigations."""
    safe_nonce = html.escape(nonce, quote=True)
    safe_notice = html.escape(notice) if notice else ""
    banner = f'<p class="error" role="alert">{safe_notice}</p>' if safe_notice else ""
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>Alpha Harness — Private Access</title>
  <style nonce="{safe_nonce}">
    :root {{ color-scheme: dark; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100svh;
      display: grid;
      place-items: center;
      padding: 24px;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: #0b0d12;
      color: #e6eaf2;
    }}
    .card {{
      width: 100%;
      max-width: 400px;
      background: #131722;
      border: 1px solid #262c3d;
      border-radius: 12px;
      padding: 32px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 20px;
      font-size: 18px;
      font-weight: 600;
    }}
    .mark {{
      width: 28px;
      height: 28px;
      border-radius: 7px;
      background: #2f6feb;
      display: grid;
      place-items: center;
      font-weight: 700;
      color: #fff;
      font-size: 14px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 20px; font-weight: 600; }}
    p.sub {{ margin: 0 0 22px; font-size: 13px; color: #9aa4b8; line-height: 1.45; }}
    label {{ display: block; font-size: 12px; color: #b7c0d1; margin-bottom: 6px; }}
    input {{
      width: 100%;
      height: 40px;
      margin-bottom: 14px;
      padding: 0 12px;
      border-radius: 8px;
      border: 1px solid #2c3448;
      background: #0d1018;
      color: #f3f6fc;
      font-size: 14px;
    }}
    input:focus {{ outline: 2px solid #3b82f6; border-color: transparent; }}
    button {{
      width: 100%;
      height: 42px;
      margin-top: 6px;
      border: 0;
      border-radius: 8px;
      background: #2f6feb;
      color: #fff;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
    }}
    button:disabled {{ opacity: 0.6; cursor: wait; }}
    .error {{
      margin: 0 0 14px;
      padding: 10px 12px;
      border-radius: 8px;
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.35);
      color: #fca5a5;
      font-size: 13px;
    }}
    .hidden {{ display: none; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand"><span class="mark" aria-hidden="true">&#945;</span>Alpha Harness</div>
    <h1>Private Access</h1>
    <p class="sub">Sign in with your hosted workspace credentials to continue.</p>
    {banner}
    <p id="err" class="error hidden" role="alert"></p>
    <form id="access-form" autocomplete="on">
      <label for="username">Username</label>
      <input id="username" name="username" type="text" autocomplete="username" required autofocus>
      <label for="password">Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button id="submit-btn" type="submit">Continue</button>
    </form>
  </main>
  <script nonce="{safe_nonce}">
    const form = document.getElementById("access-form");
    const err = document.getElementById("err");
    const btn = document.getElementById("submit-btn");
    form.addEventListener("submit", async (e) => {{
      e.preventDefault();
      err.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "Signing in…";
      try {{
        const res = await fetch("/_access/login", {{
          method: "POST",
          credentials: "same-origin",
          headers: {{
            "Content-Type": "application/json",
            "X-Harness-Client": "1"
          }},
          body: JSON.stringify({{
            username: document.getElementById("username").value,
            password: document.getElementById("password").value
          }})
        }});
        if (res.ok) {{
          window.location.reload();
          return;
        }}
        let msg = "Sign-in failed.";
        try {{
          const data = await res.json();
          if (data && data.detail && data.detail.message) msg = data.detail.message;
        }} catch {{}}
        err.textContent = msg;
        err.classList.remove("hidden");
      }} catch {{
        err.textContent = "Network error while signing in.";
        err.classList.remove("hidden");
      }} finally {{
        btn.disabled = false;
        btn.textContent = "Continue";
      }}
    }});
  </script>
</body>
</html>
"""


if __name__ == "__main__":
    import sys

    checks = {
        "local mode does not require credentials": not cloud_mode()
        or access_credentials() is not None,
        "configured host list is non-empty": bool(allowed_hosts()),
        "configured origin list is non-empty": bool(allowed_origins()),
    }
    if failed := [name for name, ok in checks.items() if not ok]:
        raise SystemExit(f"cloud access self-check failed: {'; '.join(failed)}")
    sys.stdout.write(f"{len(checks)} cloud access checks passed\n")
