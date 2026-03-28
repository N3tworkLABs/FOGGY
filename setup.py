#!/usr/bin/env python3
"""
setup.py  —  Project FOGGY
===========================
One-command installer. Run this ONCE after cloning the repo:

    python setup.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

DIRS = [
    ROOT / "data" / "input",
    ROOT / "data" / "anonymized",
    ROOT / "data" / "ai-responses",
    ROOT / "data" / "restored",
    ROOT / "reports",
]

def step(msg: str) -> None:
    print(f"\n  ▶  {msg}")

def run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True)

def main() -> None:
    print("\n" + "=" * 52)
    print("  🌫️  Project FOGGY — Setup")
    print("=" * 52)

    step("Creating data directories...")
    for d in DIRS:
        d.mkdir(parents=True, exist_ok=True)
        print(f"     ✔  {d.relative_to(ROOT)}")

    step("Installing Python dependencies...")
    run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])

    step("Downloading spaCy model (en_core_web_sm)...")
    run([sys.executable, "-m", "spacy", "download", "en_core_web_sm"])

    print("\n" + "=" * 52)
    print("  ✅  Setup complete!")
    print("\n  Quick start:")
    print("    1. Drop a .conf file into  data/input/")
    print("    2. Run:  python src/viewer.py")
    print("    3. Open  http://localhost:8765")
    print("=" * 52 + "\n")

if __name__ == "__main__":
    main()
