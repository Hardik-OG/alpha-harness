"""Private cloud access shared by HTTP and WebSocket entry points.

The public repository contains no access credentials. In cloud mode, both values must be
provided as runtime secrets by the hosting platform. Local desktop installs remain unchanged.
"""

import base64
import binascii
import hmac
import os
from collections.abc import Mapping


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


def authorized(headers: Mapping[str, str]) -> bool:
    """Validate an HTTP Basic Authorization header without logging its contents."""
    credentials = access_credentials()
    if credentials is None:
        return True
    raw = headers.get("authorization", "")
    scheme, separator, token = raw.partition(" ")
    if not separator or scheme.lower() != "basic" or not token:
        return False
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    username, separator, password = decoded.partition(":")
    if not separator:
        return False
    expected_user, expected_password = credentials
    return hmac.compare_digest(username, expected_user) and hmac.compare_digest(
        password, expected_password
    )


def allowed_hosts() -> list[str]:
    """Local development hosts plus explicitly configured and Render-assigned hosts."""
    hosts = {"localhost", "127.0.0.1"}
    raw = os.environ.get("ALPHA_HARNESS_ALLOWED_HOSTS", "")
    hosts.update(item.strip() for item in raw.split(",") if item.strip())
    if hostname := os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        hosts.add(hostname)
    return sorted(hosts)


def allowed_origins() -> frozenset[str]:
    """Browser origins accepted by the telemetry WebSocket."""
    origins = {"http://localhost:5173", "http://127.0.0.1:5173"}
    raw = os.environ.get("ALPHA_HARNESS_ALLOWED_ORIGINS", "")
    origins.update(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    if hostname := os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        origins.add(f"https://{hostname}")
    return frozenset(origins)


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
    sys.stdout.write(f"{len(checks)} cloud access checks passed\\n")
