"""Allow running Krypher via `python -m krypher`."""

import sys

from krypher.cli import main

if __name__ == "__main__":
    sys.exit(main())
