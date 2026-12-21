"""Permite executar com ``python -m icebreaker_rebuilt``."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
