#!/usr/bin/env python3
"""Executable entry point for PhoneCluster."""

import gc

if __name__ == "__main__":
    gc.disable()  # loading code leaves nothing to clean up; main() switches this on again before the command runs

from phonecluster.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
