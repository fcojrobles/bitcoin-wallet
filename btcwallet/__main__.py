"""Run the wallet CLI with: python -m btcwallet"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
