#!/usr/bin/env python3
"""Run VulnBank: `python3 run.py` from the vulnbank/ directory."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from backend.app import main

if __name__ == "__main__":
    main()
