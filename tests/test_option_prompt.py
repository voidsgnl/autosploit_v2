"""Interactive analyst prompts for missing Metasploit module options."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from autosploit import _prompt_required_msf_options
from core.models import CandidateModule


class RequiredOptionPromptTests(unittest.TestCase):
    def test_collects_visible_and_hidden_option_values(self) -> None:
        candidate = CandidateModule(
            module="exploit/multi/http/example",
            target_ip="192.0.2.10",
            port=443,
        )
        with patch("autosploit.console.print"), patch(
            "builtins.input", return_value="security@example.test"
        ) as visible_input, patch(
            "autosploit.getpass.getpass", return_value="secret-value"
        ) as hidden_input:
            values = _prompt_required_msf_options(
                candidate,
                [
                    ("MAILTO", "Email recipient"),
                    ("PASSWORD", "Account password"),
                ],
            )

        self.assertEqual(values, {
            "MAILTO": "security@example.test",
            "PASSWORD": "secret-value",
        })
        visible_input.assert_called_once()
        hidden_input.assert_called_once()

    def test_eof_leaves_required_setting_unset_and_returns(self) -> None:
        candidate = CandidateModule(
            module="exploit/multi/http/example",
            target_ip="192.0.2.10",
            port=443,
        )
        with patch("autosploit.console.print") as output, patch(
            "builtins.input", side_effect=EOFError
        ):
            values = _prompt_required_msf_options(
                candidate, [("MAILTO", "Email recipient")]
            )

        self.assertEqual(values, {})
        self.assertTrue(any(
            "No terminal input was available" in str(call.args[0])
            for call in output.call_args_list
        ))


if __name__ == "__main__":
    unittest.main()
