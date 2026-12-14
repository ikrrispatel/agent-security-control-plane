from __future__ import annotations

import json
from pathlib import Path

from controlplane.cli import main


def test_cli_scan_json(capsys) -> None:
    fixture = Path(__file__).parent / "fixtures" / "unsafe"
    assert main(["scan", str(fixture), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["finding_count"] > 0
