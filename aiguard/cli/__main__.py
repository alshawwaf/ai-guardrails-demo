"""``python -m aiguard.cli``, the same as ``python -m aiguard``."""

from . import main

if __name__ == "__main__":
    raise SystemExit(main())
