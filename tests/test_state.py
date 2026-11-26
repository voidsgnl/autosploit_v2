"""Tests for runtime report path resolution."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from core.models import PipelineConfig
from core.state import resolve_output_dir


class ReportPathTests(unittest.TestCase):
    def test_default_reports_are_saved_inside_the_project(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                resolve_output_dir(PipelineConfig(workspace="dvwa")),
                project_root / "reports" / "dvwa",
            )

    def test_xdg_state_home_can_override_the_project_default(self) -> None:
        with patch.dict(os.environ, {"XDG_STATE_HOME": "/tmp/autosploit-state"}):
            self.assertEqual(
                resolve_output_dir(PipelineConfig(workspace="dvwa")),
                Path("/tmp/autosploit-state/autosploit_v2/dvwa"),
            )


if __name__ == "__main__":
    unittest.main()
