"""One Fastmail login. No password or code retries."""

import json
import re
from collections.abc import Callable

import requests

from fastmail_sieve.fastmail.auth_input import parse_totp, validate_token
from fastmail_sieve.fastmail.jmap import (
    CONNECT_TIMEOUT_SECONDS,
    SESSION_URL,
    TIMEOUT_SECONDS,
    _read_body,
    _user_agent,
)

LOGIN_URL = "https://api.fastmail.com/auth/login"
LOGIN_ENDPOINT = re.compile(r"https://(?:[a-z0-9-]+\.)?api\.fastmail\.com/auth/login")
INVALID = "Unexpected Fastmail login response. No credentials were saved."


def _post(session, url, payload):
    try:
        with session.post(
            url,
            json=payload,
            allow_redirects=False,
            stream=True,
            timeout=(CONNECT_TIMEOUT_SECONDS, TIMEOUT_SECONDS),
        ) as response:
            if response.status_code not in (200, 201):
                raise RuntimeError(
                    f"Fastmail declined login (HTTP {response.status_code})."
                )
            data = json.loads(_read_body(response))
            if not isinstance(data, dict):
                raise RuntimeError(INVALID)
            return response.status_code, data
    except (ValueError, requests.RequestException, OSError):
        # HTTP exceptions can contain parts of the request.
        raise RuntimeError("Could not complete Fastmail login.") from None


def _answer(session, step, method, prompt):
    methods = step.get("methods")
    if not isinstance(methods, list) or not any(
        isinstance(item, dict) and item.get("type") == method for item in methods
    ):
        raise RuntimeError(f"Fastmail did not offer the expected {method} step.")

    login_id = step.get("loginId")
    url = step.get("nextUrl")
    if not isinstance(login_id, str) or not login_id:
        raise RuntimeError(INVALID)
    if not isinstance(url, str) or not LOGIN_ENDPOINT.fullmatch(url):
        raise RuntimeError("Unexpected Fastmail login destination.")

    value = prompt()
    if not value:
        raise RuntimeError("Login cancelled.")
    if method == "totp" and not re.fullmatch(r"[0-9]{6}", value):
        raise RuntimeError("Enter the six digits from your authenticator.")

    payload = {"type": method, "loginId": login_id}
    if method == "username":
        payload["username"] = value
    else:
        payload.update(value=value, remember=False)
    return _post(session, url, payload)


def login(username: str, password: str, totp_secret: str) -> dict[str, str]:
    """Return in-memory credentials for get_script and other Fastmail calls.

    Accept a Base32 secret or an otpauth://totp/ URI. Generate the code only
    when challenged. A failed login raises RuntimeError.
    """
    if not username.strip() or not password:
        raise RuntimeError("A Fastmail username and password are required.")

    totp = parse_totp(totp_secret)
    return login_with_prompts(lambda: username.strip(), lambda: password, totp.now)


def login_with_prompts(
    username: Callable[[], str], password: Callable[[], str], totp: Callable[[], str]
) -> dict[str, str]:
    """Ask for each input only when Fastmail offers its challenge."""
    with requests.Session() as session:
        session.trust_env = False
        session.headers.update(
            {"User-Agent": _user_agent(), "Accept": "application/json"}
        )
        status, step = _post(session, LOGIN_URL, {"type": "start"})
        for method, prompt in (
            ("username", username),
            ("password", password),
            ("totp", totp),
        ):
            if status != 200:
                raise RuntimeError(INVALID)
            status, step = _answer(session, step, method, prompt)

        if status != 201:
            raise RuntimeError("Fastmail did not complete two-step verification.")

        token = step.get("accessToken")
        request = session.prepare_request(requests.Request("GET", SESSION_URL))
        cookie = request.headers.get("Cookie")
        if not isinstance(token, str) or not isinstance(cookie, str) or not cookie:
            raise RuntimeError(INVALID)
        return {"token": validate_token(token), "cookie": cookie}
