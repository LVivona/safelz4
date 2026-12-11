import subprocess
import sys
from pathlib import Path

REPO_DIR = Path(__file__).parent.parent
BENCHES_DIR = REPO_DIR / "benches"
OUTPUT_DIR = REPO_DIR / "benches" / "results"

if __name__ == "__main__":
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    for f in BENCHES_DIR.glob("*.py"):
        output = OUTPUT_DIR / f"{f.stem}.json"
        if not output.exists():
            subprocess.run(
                [sys.executable, f, "-o", output]
            )
        else:
            print(f"skip: {output}...")
        