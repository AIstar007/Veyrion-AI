"""Run the offline tests against temporary, isolated workspaces."""

import os
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    os.chdir(Path(__file__).resolve().parent)
    os.environ.pop("VEYRION_POSTGRES", None)
    os.environ["VEYRION_MODEL_MODE"] = "offline"
    subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], check=True
    )
    if "--browser" in sys.argv:
        subprocess.run([sys.executable, "tests/browser.py"], check=True)
