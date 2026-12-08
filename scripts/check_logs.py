"""Check service logs for the disposable credentials exercised by the acceptance suite."""

import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
logs = (root / "services.log").read_text()
markers = json.loads((root / "leak_markers.json").read_text())
markers += ["BEGIN PRIVATE KEY", "client_assertion=", "Bearer eyJ", "download-secret"]
if any(marker and marker in logs for marker in markers):
    raise SystemExit("FAIL: credential material found in service logs (values omitted)")
print("PASS: service logs contain none of the exercised credential markers")
