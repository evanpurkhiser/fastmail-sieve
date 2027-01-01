import base64
import contextlib
import getpass
import io
import json
import os
import warnings
from unittest.mock import patch

import responses

from fastmail_sieve.cli import main
from fastmail_sieve.fastmail.auth_input import parse_totp
from fastmail_sieve.fastmail.blocks import get_script
from fastmail_sieve.fastmail.login import LOGIN_URL, login
from tests.support import FastmailCase
from tests.test_auth import TOKEN

REGION = "https://phl.api.fastmail.com/auth/login"
ACCOUNT = "me@example.com"
PASSWORD = "test-only-password"
CODE = "012345"
COOKIE = "__Http-s_test=test-only-cookie"
# RFC 6238 Appendix B, SHA-1 at 59 seconds, truncated to six digits.
SEED = base64.b32encode(b"1234567890" * 2).decode()
GENERATED = "287082"
URI = f"otpauth://totp/Fastmail?secret={SEED}&digits=6"


def challenge(method, url=REGION):
    return {"nextUrl": url, "loginId": f"test-{method}", "methods": [{"type": method}]}


ENV = {
    "FASTMAIL_SIEVE_USERNAME": ACCOUNT,
    "FASTMAIL_SIEVE_PASSWORD": PASSWORD,
    "FASTMAIL_SIEVE_TOTP_SECRET": SEED,
}


class LoginTest(FastmailCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.dict(os.environ, clear=True))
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
        for secret in (TOKEN, COOKIE, PASSWORD, CODE, SEED, GENERATED):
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

    def reply_script(self):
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

    def payload(self, index):
        body = self.http.calls[index].request.body
        assert isinstance(body, bytes)
        return json.loads(body)

    def test_totp_from_base32_or_setup_uri(self):
        for value in (SEED, URI, SEED.lower(), SEED[:8] + " " + SEED[8:]):
            self.assertEqual(parse_totp(value).at(59), GENERATED)

    def test_script_can_read_sieve_directly_with_login_result(self):
        self.finish()
        self.reply_script()
        with patch("pyotp.TOTP.now", return_value=GENERATED):
            credentials = login(ACCOUNT, PASSWORD, SEED)
        self.assertEqual(credentials, {"token": TOKEN, "cookie": COOKIE})
        self.assertEqual(get_script(credentials).start, "")
        self.assertEqual(self.seen, [(TOKEN, "SieveBlocks/get")])
        self.prompt.assert_not_called()
        self.backend.assert_not_called()
        self.save.assert_not_called()

    def test_short_secret_with_warnings_as_errors(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            with self.assertRaisesRegex(RuntimeError, "shorter than 128 bits"):
                login(ACCOUNT, PASSWORD, SEED[:16])
        self.assertEqual(len(self.http.calls), 0)

    def test_invalid_script_inputs_fail_before_login(self):
        for secret in (
            "",
            SEED + "!",
            URI + "&period=0",
            URI + "&digits=8",
            URI.replace("totp/", "hotp/"),
        ):
            with self.assertRaises(RuntimeError) as raised:
                login(ACCOUNT, PASSWORD, secret)
            self.assertNotIn(SEED, str(raised.exception))
        self.assertEqual(len(self.http.calls), 0)

    def test_login_uses_each_challenge_once_and_stores_only_session(self):
        self.finish()
        self.assertEqual(self.run_login(), 0)
        requests = [self.payload(i) for i in range(4)]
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

    def test_secret_is_prompted_privately_and_only_the_code_is_submitted(self):
        self.finish()
        self.prompt.side_effect = [ACCOUNT, PASSWORD, SEED]
        with patch("pyotp.TOTP.now", return_value=GENERATED):
            self.assertEqual(self.run_login("--prompt-totp-secret"), 0)
        self.assertTrue(self.prompt.call_args.kwargs["hide_input"])
        body = self.http.calls[3].request.body
        assert isinstance(body, bytes)
        self.assertEqual(json.loads(body)["value"], GENERATED)
        self.assertNotIn(SEED.encode(), body)
        self.save.assert_called_once_with(ACCOUNT, TOKEN, COOKIE)

    def test_setup_uri_works_with_check(self):
        self.finish()
        self.prompt.side_effect = [ACCOUNT, PASSWORD, URI]
        with (
            patch("pyotp.TOTP.now", return_value=GENERATED),
            patch("fastmail_sieve.commands.auth.get_script") as read,
        ):
            self.assertEqual(self.run_login("--prompt-totp-secret", "--check"), 0)
        body = self.http.calls[3].request.body
        assert isinstance(body, bytes)
        self.assertEqual(json.loads(body)["value"], GENERATED)
        self.assertNotIn(SEED.encode(), body)
        read.assert_called_once()
        self.save.assert_not_called()

    def test_malformed_secret_stops_before_sending_a_code(self):
        self.challenge_password()
        self.http.add(responses.POST, REGION, json=challenge("totp"))
        self.prompt.side_effect = [ACCOUNT, PASSWORD, SEED + "!"]
        self.assertEqual(self.run_login("--prompt-totp-secret"), 1)
        self.assertEqual(len(self.http.calls), 3)
        self.save.assert_not_called()

    def test_check_reads_sieve_without_a_keychain(self):
        self.finish()
        self.backend.return_value = (None, "none")
        self.reply_script()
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

    def test_unattended_check_from_environment(self):
        self.finish()
        self.reply_script()
        self.tty.return_value = False
        with (
            patch.dict(os.environ, ENV),
            patch("pyotp.TOTP.now", return_value=GENERATED),
        ):
            self.assertEqual(self.run_login("--check"), 0)
        self.assertEqual(self.payload(1)["username"], ACCOUNT)
        self.assertEqual(self.payload(2)["value"], PASSWORD)
        self.assertEqual(self.payload(3)["value"], GENERATED)
        self.prompt.assert_not_called()
        self.backend.assert_not_called()
        self.save.assert_not_called()

    def test_stdin_order_is_fixed_and_overrides_environment(self):
        self.finish()
        with (
            patch.dict(os.environ, dict.fromkeys(ENV, "ignored")),
            patch("sys.stdin", io.StringIO(f" {PASSWORD}  \r\n{URI}")),
            patch("pyotp.TOTP.now", return_value=GENERATED),
        ):
            self.assertEqual(
                self.run_login(
                    "--totp-secret-stdin",
                    "--username",
                    ACCOUNT,
                    "--password-stdin",
                    "--yes",
                ),
                0,
            )
        self.assertEqual(self.payload(1)["username"], ACCOUNT)
        self.assertEqual(self.payload(2)["value"], f" {PASSWORD}  ")
        self.assertEqual(self.payload(3)["value"], GENERATED)
        self.prompt.assert_not_called()
        self.confirm.assert_not_called()
        self.save.assert_called_once_with(ACCOUNT, TOKEN, COOKIE)

    def test_either_secret_can_come_from_stdin(self):
        for flag, name in (
            ("--password-stdin", "FASTMAIL_SIEVE_PASSWORD"),
            ("--totp-secret-stdin", "FASTMAIL_SIEVE_TOTP_SECRET"),
        ):
            self.finish()
            env = ENV.copy()
            with (
                patch("sys.stdin", io.StringIO(env.pop(name) + "\n")),
                patch.dict(os.environ, env),
            ):
                self.assertEqual(self.run_login(flag, "--yes"), 0)
        self.assertEqual(self.save.call_count, 2)
        self.prompt.assert_not_called()

    def test_stdin_requires_exactly_one_nonempty_line_per_flag(self):
        for data in (
            "",
            "\n",
            PASSWORD + "\n",
            PASSWORD + "\n\n",
            f"{PASSWORD}\n{SEED}\nyes\n",
        ):
            with patch("sys.stdin", io.StringIO(data)), patch.dict(os.environ, ENV):
                self.assertEqual(
                    self.run_login("--password-stdin", "--totp-secret-stdin", "--yes"),
                    2,
                )
        self.assertEqual(len(self.http.calls), 0)
        self.save.assert_not_called()

    def test_unattended_login_requires_all_inputs_and_a_storage_choice(self):
        with patch("sys.stdin", io.StringIO("yes\n")):
            self.assertEqual(self.run_login("--check"), 2)
            with patch.dict(os.environ, ENV):
                self.assertEqual(self.run_login(), 2)
                self.assertEqual(self.run_login("--check", "--yes"), 2)
        self.assertEqual(len(self.http.calls), 0)
        self.prompt.assert_not_called()
        self.confirm.assert_not_called()
        self.save.assert_not_called()

    def test_secrets_cannot_be_echoed_by_terminal_or_usage_errors(self):
        self.assertEqual(self.run_login("--username", "--password-stdin", "--check"), 2)
        self.assertEqual(self.run_login("--password-stdin", "--check"), 2)
        self.assertEqual(self.run_login("--password-stdin", PASSWORD), 2)
        self.assertEqual(self.run_login("--totp-secret-stdin", SEED), 2)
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
