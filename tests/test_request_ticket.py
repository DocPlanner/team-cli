"""Tests for the ticket check in `team request`.

Run from the repository root with the package dependencies installed:
    python -m unittest discover -s tests
(or python -m pytest tests)

No network: authentication, settings, policy and the request API are patched.
All values are placeholders.
"""
import contextlib
import io
import unittest
from unittest import mock

from team_cli import cli

ACCOUNT = {"id": "123456789012", "name": "example-account"}
OTHER_ACCOUNT = {"id": "210987654321", "name": "other-account"}
ROLE = {"id": "ps-0000000000000000", "name": "ExampleRole"}
POLICY = {"policy": [{"accounts": [ACCOUNT, OTHER_ACCOUNT], "permissions": [ROLE]}]}
USER = {"email": "user@example.com", "user_id": "user-1", "group_ids": []}


def _settings(ticket_no=None):
    settings = {"id": "settings", "duration": "2", "expiry": "2", "approval": True}
    if ticket_no is not None:
        settings["ticketNo"] = ticket_no
    return settings


class RequestTicketTest(unittest.TestCase):
    def _run(self, argv, settings, accounts=None, prompts=None):
        """Run `team request` with every remote call patched.

        Returns (exit_code, create_request mock, stdout, stderr).
        """
        args = cli.build_parser().parse_args(["request", *argv])
        stdout, stderr = io.StringIO(), io.StringIO()
        exit_code = 0
        with contextlib.ExitStack() as stack:
            p = lambda name, **kw: stack.enter_context(mock.patch.object(cli, name, **kw))
            p("_ensure_tokens", return_value={"id_token": "placeholder"})
            p("get_user_info", return_value=USER)
            p("get_user_policy", return_value=POLICY)
            p("get_settings", return_value=settings)
            p("with_spinner", side_effect=lambda _msg: contextlib.nullcontext())
            p("validate_request", return_value={"valid": True})
            create = p("create_request", return_value={"id": "req-0001", "status": "pending"})
            p("select_accounts", return_value=accounts or [ACCOUNT])
            p("select_role", return_value=ROLE)
            p("prompt_duration", return_value=1)
            p("prompt_justification_and_ticket", side_effect=prompts or [])
            stack.enter_context(contextlib.redirect_stdout(stdout))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            try:
                cli.cmd_request(args)
            except SystemExit as e:
                exit_code = e.code
        return exit_code, create, stdout.getvalue(), stderr.getvalue()

    # Flag mode -----------------------------------------------------------

    def test_flag_mode_stops_when_a_ticket_is_required_and_missing(self):
        for extra in ([], ["--ticket", ""], ["--ticket", "   "], ["--ticket", "\t"],
                      ["--ticket", "\u200b"], ["--ticket", "\u00a0"], ["--ticket", "\ufeff"],
                      ["--ticket", " \u200b\u200d\u2060 "], ["--ticket", "\u034f"],
                      ["--ticket", "\ufe0f"], ["--ticket", "\u3164"], ["--ticket", "\u2800"],
                      ["--ticket", "\u0301"], ["--ticket", "\U000e0020"]):
            with self.subTest(extra=extra):
                code, create, _out, err = self._run(
                    ["-a", ACCOUNT["name"], "-j", "Placeholder reason", *extra],
                    _settings(ticket_no=True),
                )
                self.assertEqual(code, 1)
                create.assert_not_called()
                self.assertIn("A ticket is required", err)
                self.assertIn("--ticket", err)

    def test_flag_mode_sends_when_a_ticket_is_required_and_given(self):
        code, create, _out, _err = self._run(
            ["-a", ACCOUNT["name"], "-j", "Placeholder reason", "-t", "ABC-123"],
            _settings(ticket_no=True),
        )
        self.assertEqual(code, 0)
        create.assert_called_once()
        self.assertEqual(create.call_args.args[0]["ticketNo"], "ABC-123")

    def test_flag_mode_unchanged_when_no_ticket_is_required(self):
        for settings in (_settings(ticket_no=False), _settings(), {}, None):
            for extra, sent in (([], ""), (["-t", "   "], "   "), (["-t", "free text"], "free text")):
                with self.subTest(settings=settings, extra=extra):
                    code, create, _out, err = self._run(
                        ["-a", ACCOUNT["name"], "-j", "Placeholder reason", *extra],
                        settings,
                    )
                    self.assertEqual(code, 0)
                    create.assert_called_once()
                    self.assertEqual(create.call_args.args[0]["ticketNo"], sent)
                    self.assertNotIn("A ticket is required", err)

    def test_flag_mode_sends_visible_text_unchanged_when_required(self):
        # The CLI checks only for a blank ticket. The server checks the format.
        for ticket in ("ABC-123", "x", "free text", "\u200bABC-123"):
            with self.subTest(ticket=ticket):
                code, create, _out, _err = self._run(
                    ["-a", ACCOUNT["name"], "-j", "Placeholder reason", "-t", ticket],
                    _settings(ticket_no=True),
                )
                self.assertEqual(code, 0)
                create.assert_called_once()
                self.assertEqual(create.call_args.args[0]["ticketNo"], ticket)

    def test_ticket_missing_helper(self):
        for blank in (None, "", " ", "\t\n", "\u200b", "\u200c", "\u200d", "\u2060",
                      "\ufeff", "\u00a0", "\u3000", "\u2028", "\x00", " \u200b ",
                      "\u034f", "\ufe0f", "\ufe00", "\u180b", "\u0301", "\u20dd",
                      "\u3164", "\u115f", "\u1160", "\uffa0", "\u2800", "\u00ad",
                      "\u061c", "\u17b4", "\U000e0020", "\U000e0100", "\U0001d173",
                      "\U0001bca0", "\ue000", "\u0378", "\u034f\ufe0f\u200b"):
            with self.subTest(blank=repr(blank)):
                self.assertTrue(cli._ticket_missing(blank))
        for ch in (chr(c) for c in range(0x21, 0x7f)):  # every printable ASCII character
            with self.subTest(ch=ch):
                self.assertFalse(cli._ticket_missing(ch))
        for text in ("ABC-123", "x", "\u200bx", "1", "\u034fx", "-", "#", "\u00e9"):
            with self.subTest(text=text):
                self.assertFalse(cli._ticket_missing(text))

    def test_only_boolean_true_requires_a_ticket(self):
        for value in ("true", 1, "yes"):
            with self.subTest(value=value):
                code, create, _out, _err = self._run(
                    ["-a", ACCOUNT["name"], "-j", "Placeholder reason"],
                    _settings(ticket_no=value),
                )
                self.assertEqual(code, 0)
                create.assert_called_once()

    # Interactive mode ----------------------------------------------------

    def test_interactive_mode_does_not_send_without_a_ticket_when_required(self):
        for blank in ("", " ", "   ", "\t", "\n", " \t\n ", "\u200b", "\u00a0", "\ufeff",
                      "\u3000", " \u200b\u200d\u2060 ", "\u034f", "\ufe0f", "\u3164",
                      "\u115f", "\uffa0", "\u2800", "\u0301", "\u00ad"):
            with self.subTest(blank=blank):
                code, create, out, _err = self._run(
                    [], _settings(ticket_no=True),
                    prompts=[("Placeholder reason", blank)],
                )
                self.assertEqual(code, 0)
                create.assert_not_called()
                self.assertIn("not sent", out)
                self.assertIn("A ticket is required", out)

    def test_interactive_mode_with_blank_ticket_flag_when_required(self):
        for blank in ("", "   ", "\t", "\u200b", "\u00a0", "\u034f", "\ufe0f"):
            with self.subTest(blank=blank):
                code, create, out, _err = self._run(
                    ["-j", "Placeholder reason", "-t", blank], _settings(ticket_no=True),
                )
                self.assertEqual(code, 0)
                create.assert_not_called()
                self.assertIn("not sent", out)

    def test_interactive_mode_with_justification_flag_and_no_ticket_when_required(self):
        code, create, out, _err = self._run(
            ["-j", "Placeholder reason"], _settings(ticket_no=True),
        )
        self.assertEqual(code, 0)
        create.assert_not_called()
        self.assertIn("not sent", out)

    def test_interactive_mode_sends_only_the_accounts_with_a_ticket(self):
        code, create, out, _err = self._run(
            [], _settings(ticket_no=True),
            accounts=[ACCOUNT, OTHER_ACCOUNT],
            prompts=[("Placeholder reason", "ABC-123"), ("Placeholder reason", "   ")],
        )
        self.assertEqual(code, 0)
        self.assertEqual(create.call_count, 1)
        self.assertEqual(create.call_args.args[0]["accountId"], ACCOUNT["id"])
        self.assertEqual(create.call_args.args[0]["ticketNo"], "ABC-123")
        self.assertIn(f"{OTHER_ACCOUNT['name']} → not sent", out)
        self.assertNotIn(f"{ACCOUNT['name']} → not sent", out)

    def test_interactive_mode_unchanged_when_no_ticket_is_required(self):
        for settings in (_settings(ticket_no=False), _settings(), {}, None):
            with self.subTest(settings=settings):
                code, create, _out, _err = self._run(
                    [], settings, prompts=[("Placeholder reason", "")],
                )
                self.assertEqual(code, 0)
                create.assert_called_once()
                self.assertEqual(create.call_args.args[0]["ticketNo"], "")


if __name__ == "__main__":
    unittest.main()
