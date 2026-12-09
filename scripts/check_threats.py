"""
Verify that every test name cited in THREATS.md exists in tests/.
"""

import pathlib
import re
import sys


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    threats_text = (root / "THREATS.md").read_text(encoding="utf-8")
    cited = sorted(set(re.findall(r"`(test_[a-zA-Z0-9_]+)`", threats_text)))

    defined: set[str] = set()
    for test_file in (root / "tests").glob("test_*.py"):
        content = test_file.read_text(encoding="utf-8")
        defined.update(re.findall(r"def (test_[a-zA-Z0-9_]+)\(", content))

    missing = [t for t in cited if t not in defined]
    print(f"Cited tests in THREATS.md: {len(cited)}")
    if missing:
        print(f"MISSING tests: {missing}")
        return 1
    print("OK: all cited tests exist in tests/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
