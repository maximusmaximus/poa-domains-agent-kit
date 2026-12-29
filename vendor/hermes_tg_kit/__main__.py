"""Allow `python -m hermes_tg_kit`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
