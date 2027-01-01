"""Interactive Fastmail sign-in in a new, temporary browser context."""

import os
from urllib.parse import urlsplit

from fastmail_sieve.fastmail.auth_input import TOKEN_PREFIX, validate_token

LOGIN = "https://app.fastmail.com/login/"
LOGIN_TIMEOUT_MS = 300_000


def _session_request(request):
    url = urlsplit(request.url)
    if (url.scheme, url.netloc, url.path.rstrip("/")) != (
        "https",
        "api.fastmail.com",
        "/jmap/api",
    ) or request.method != "POST":
        return False

    return (
        request.header_value("origin") == "https://app.fastmail.com"
        and (request.header_value("authorization") or "").startswith(
            f"Bearer {TOKEN_PREFIX}"
        )
        and bool(request.header_value("cookie"))
    )


def sign_in():
    if os.environ.get("DEBUG") or os.environ.get("PWDEBUG"):
        raise RuntimeError("Disable DEBUG and PWDEBUG before browser sign-in.")

    try:
        from playwright.sync_api import Error, sync_playwright
        from playwright.sync_api import TimeoutError as BrowserTimeout
    except ImportError:
        raise RuntimeError(
            "Install fastmail-sieve[browser] and run playwright install chromium."
        ) from None

    try:
        with (
            sync_playwright() as playwright,
            playwright.chromium.launch(
                headless=False, chromium_sandbox=True
            ) as browser,
        ):
            page = browser.new_page(accept_downloads=False)
            with page.expect_request(
                _session_request, timeout=LOGIN_TIMEOUT_MS
            ) as login:
                page.goto(LOGIN, wait_until="commit")
            request = login.value
            token = validate_token(request.header_value("authorization") or "")
            cookie = request.header_value("cookie")
            if not cookie:
                raise RuntimeError("Fastmail did not provide a session cookie.")
            return token, cookie
    except BrowserTimeout:
        raise RuntimeError("Browser sign-in timed out. Run auth login again.") from None
    except Error:
        # Browser errors can contain request data.
        raise RuntimeError(
            "Browser sign-in failed or the window closed. Check that Chromium "
            "is installed (playwright install chromium) and a display is available."
        ) from None
