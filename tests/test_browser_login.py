import contextlib
import io
import os
import sys
import unittest
from unittest.mock import MagicMock, Mock, patch

from fastmail_sieve.cli import main
from fastmail_sieve.fastmail.browser import _session_request, sign_in

from .test_auth import COOKIE, TOKEN

AUTH = "fastmail_sieve.commands.auth"
BACKEND = "keyring.backends.macOS.Keyring"


class BrowserLoginTest(unittest.TestCase):
    def setUp(self):
        self.start = self.enterContext(
            patch(AUTH + ".sign_in", return_value=(TOKEN, COOKIE))
        )
        self.save = self.enterContext(patch(AUTH + ".store_keychain"))
        self.check = self.enterContext(
            patch(AUTH + ".jmap", return_value={"username": "me@example.org"})
        )
        self.backend = self.enterContext(
            patch(AUTH + ".keychain_backend", return_value=(BACKEND, "secure"))
        )

    def login(self, *opts, answer="yes", tty=True):
        stdin = io.StringIO(answer + "\n")
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("sys.stdin", stdin),
            patch.object(stdin, "isatty", return_value=tty),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            result = main(["auth", *opts, "login"])
        for secret in (TOKEN, COOKIE):
            self.assertNotIn(secret, stdout.getvalue() + stderr.getvalue())
        return result

    def test_confirm_verified_account(self):
        self.assertEqual(self.login(), 0)
        self.check.assert_called_once()
        self.save.assert_called_once_with("me@example.org", TOKEN, COOKIE)

    def test_declined_or_invalid_session(self):
        self.assertEqual(self.login(answer="n"), 130)
        self.check.return_value = {}
        self.assertEqual(self.login(), 1)
        self.save.assert_not_called()

    def test_preconditions_checked_before_opening_browser(self):
        self.assertEqual(self.login("--stdin"), 2)
        self.assertEqual(self.login(tty=False), 2)
        for backend in (
            None,
            "keyring.backends.chainer.ChainerBackend",
            "keyrings.alt.file.PlaintextKeyring",
        ):
            self.backend.return_value = (backend, "secure")
            self.assertEqual(self.login(), 1)
        self.start.assert_not_called()
        self.save.assert_not_called()


class BrowserTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.request = Mock(url="https://api.fastmail.com/jmap/api/", method="POST")
        self.headers = {
            "origin": "https://app.fastmail.com",
            "authorization": "Bearer " + TOKEN,
            "cookie": COOKIE,
        }
        self.request.header_value.side_effect = self.headers.get

    def test_only_fastmail_session_requests(self):
        self.assertTrue(_session_request(self.request))
        for url in (
            "http://api.fastmail.com/jmap/api/",
            "https://api.fastmail.com.example.org/jmap/api/",
            "https://api.fastmail.com/login/",
        ):
            with patch.object(self.request, "url", url):
                self.assertFalse(_session_request(self.request))
        with patch.object(self.request, "method", "GET"):
            self.assertFalse(_session_request(self.request))
        for key in self.headers:
            with patch.dict(self.headers, {key: ""}):
                self.assertFalse(_session_request(self.request))

    def test_missing_extra_and_debug_logging(self):
        with (
            patch.dict(sys.modules, {"playwright.sync_api": None}),
            self.assertRaisesRegex(RuntimeError, "install chromium"),
        ):
            sign_in()
        with (
            patch.dict(os.environ, {"DEBUG": "pw:*"}),
            self.assertRaisesRegex(RuntimeError, "DEBUG"),
        ):
            sign_in()

    def test_closes_browser_and_sanitizes_failures(self):
        api = MagicMock(Error=Exception, TimeoutError=TimeoutError)
        self.enterContext(patch.dict(sys.modules, {"playwright.sync_api": api}))
        launch = api.sync_playwright.return_value.__enter__.return_value.chromium.launch
        browser = launch.return_value.__enter__.return_value
        page = browser.new_page.return_value
        page.expect_request.return_value.__enter__.return_value.value = self.request
        self.assertEqual(sign_in(), (TOKEN, COOKIE))
        for error, match in [
            (TimeoutError(TOKEN), "timed out"),
            (Exception(COOKIE), "window closed"),
        ]:
            page.goto.side_effect = error
            with self.assertRaisesRegex(RuntimeError, match) as raised:
                sign_in()
            self.assertNotIn(str(error), str(raised.exception))
        self.assertEqual(launch.return_value.__exit__.call_count, 3)
