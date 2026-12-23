"""Entry point, so `python main.py scan 192.168.1.10` and PyInstaller both work."""

import sys

from portwatch.cli import main

if __name__ == "__main__":
    sys.exit(main())
