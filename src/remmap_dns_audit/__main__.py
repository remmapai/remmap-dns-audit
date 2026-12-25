"""Module entry point for python -m remmap_dns_audit."""

import sys
from .cli import main

if __name__ == "__main__":
    sys.exit(main())
