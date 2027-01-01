import contextlib
import getpass
import io
import json
from unittest.mock import patch

import responses

from fastmail_sieve.cli import main
from fastmail_sieve.fastmail.login import LOGIN_URL
from tests.support import FastmailCase
from tests.test_auth import TOKEN

REGION = "https://phl.api.fastmail.com/auth/login"
ACCOUNT = "me@example.com"
PASSWORD = "test-only-password"
CODE = "012345"
COOKIE = "__Http-s_test=test-only-cookie"


def challenge(method, url=REGION):
    return {"nextUrl": url, "loginId": f"test-{method}", "methods": [{"type": method}]}


class LoginTest(FastmailCase):
    def setUp(self):
        super().setUp()
        self.save = self.enterContext(
            patch("fastmail_sieve.commands.auth.store_keychain")
        )
        self.backend = self.enterContext(
            patch(
                "fastmail_sieve.commands.auth.keychain_backend",
                return_value=("keyring.backends.macOS.Keyring", "secure"),
            )
        )
        self.prompt = self.enterContext(
            patch("click.prompt", side_effect=[ACCOUNT, PASSWORD, CODE])
        )
        self.confirm = self.enterContext(patch("click.confirm"))
        self.tty = self.enterContext(patch("sys.stdin.isatty", return_value=True))

    def run_login(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = main(["auth", "login", *args])
        for secret in (TOKEN, COOKIE, PASSWORD, CODE):
            self.assertNotIn(secret, output.getvalue())
        return result

    def challenge_password(self):
        self.http.add(responses.POST, LOGIN_URL, json=challenge("username"))
        self.http.add(responses.POST, REGION, json=challenge("password"))

    def finish(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("totp"))
        self.http.add(
            responses.POST,
            REGION,
            status=201,
            json={"accessToken": TOKEN},
            headers={
                "Set-Cookie": COOKIE
                + "; Secure; HttpOnly; Domain=api.fastmail.com; Path=/"
            },
        )

    def test_login_uses_each_challenge_once_and_stores_only_session(self):
        self.finish()
        self.assertEqual(self.run_login(), 0)
        requests = []
        for call in self.http.calls[:4]:
            body = call.request.body
            assert isinstance(body, bytes)
            requests.append(json.loads(body))
        self.assertEqual(
            [r.get("loginId") for r in requests],
            [None, "test-username", "test-password", "test-totp"],
        )
        self.assertEqual(requests[1]["username"], ACCOUNT)
        self.assertEqual(requests[2]["value"], PASSWORD)
        self.assertEqual(requests[3]["value"], CODE)
        self.assertFalse(requests[3]["remember"])
        self.confirm.assert_called_once()
        self.save.assert_called_once_with(ACCOUNT, TOKEN, COOKIE)

    def test_check_reads_sieve_without_a_keychain(self):
        self.finish()
        self.backend.return_value = (None, "none")
        script = {
            k: ""
            for k in (
                "sieveRequire",
                "sieveAtStart",
                "sieveForBlocked",
                "sieveAtMiddle",
                "sieveForRules",
                "sieveAtEnd",
            )
        }
        self.reply("SieveBlocks/get", {"list": [script]})
        self.assertEqual(self.run_login("--check"), 0)
        self.assertEqual([name for _, name in self.seen], ["SieveBlocks/get"])
        self.save.assert_not_called()

    def test_never_prompt_for_password_at_a_foreign_origin(self):
        self.http.add(responses.POST, LOGIN_URL, json=challenge("username"))
        self.http.add(
            responses.POST,
            REGION,
            json=challenge(
                "password", "https://api.fastmail.com.example.org/auth/login"
            ),
        )
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(self.prompt.call_count, 1)
        self.save.assert_not_called()

    def test_password_rejection_does_not_retry_redirect_or_echo_response(self):
        self.challenge_password()
        self.http.add(
            responses.POST,
            REGION,
            status=307,
            headers={"Location": "https://example.org/"},
            body=PASSWORD,
        )
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(len(self.http.calls), 3)
        self.assertEqual(self.prompt.call_count, 2)
        self.save.assert_not_called()

    def test_unsupported_second_factor_stops_before_prompting(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("passkey"))
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(self.prompt.call_count, 2)
        self.save.assert_not_called()

    def test_incomplete_session_is_not_stored(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("totp"))
        self.http.add(responses.POST, REGION, status=201, json={"accessToken": TOKEN})
        self.assertEqual(self.run_login(), 1)
        self.save.assert_not_called()

    def test_interactive_only(self):
        self.tty.return_value = False
        self.assertEqual(self.run_login(), 2)
        self.assertEqual(len(self.http.calls), 0)

    def test_hidden_prompt_cannot_fall_back_to_echo(self):
        self.challenge_password()
        self.prompt.side_effect = [ACCOUNT, getpass.GetPassWarning()]
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(len(self.http.calls), 2)
        self.save.assert_not_called()

    def test_private_verification_errors_are_suppressed(self):
        self.finish()
        with patch(
            "fastmail_sieve.commands.auth.get_script", side_effect=RuntimeError(TOKEN)
        ):
            self.assertEqual(self.run_login("--check"), 1)
        self.save.assert_not_called()

    def test_bad_code_is_rejected_locally(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("totp"))
        self.prompt.side_effect = [ACCOUNT, PASSWORD, "not a code"]
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(len(self.http.calls), 3)
        self.save.assert_not_called()

    def test_rejected_code_is_never_retried(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("totp"))
        self.http.add(responses.POST, REGION, status=401, body=CODE)
        self.assertEqual(self.run_login(), 1)
        self.assertEqual(len(self.http.calls), 4)
        self.save.assert_not_called()
