"""PyInstaller entry point of the AppImage: what the `cl` console script does."""
import sys

from cryptoluggage.__main__ import __main__

if __name__ == "__main__":
    sys.exit(__main__())
