"""Launcher of the reader for Python's isolated mode, where `-m` cannot find the package:

    python3 -I acceptance/run_reader.py sync --rpcport PORT --datadir DIR --manifest-id ID --manifest-sha256 HEX --from-chain
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from acceptance.reader.main import main  # noqa: E402

main()
