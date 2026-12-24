#!/usr/bin/env python3
"""Standalone lab reset script.

Restores the database and lab_data/ files (uploads, public files, secrets,
logs) to the seeded fictional state. Safe to run at any time; does not
require the server to be running.

Usage:
    python3 tools/reset_lab.py                 # reset the local SQLite/PG DB
    python3 tools/reset_lab.py --via-api        # instead, call POST /api/lab/reset
                                                  on a running instance
"""
import argparse
import os
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def reset_direct():
    from backend import config, seed
    os.makedirs(config.DATA_DIR, exist_ok=True)
    seed.reset()
    print(f"VulnBank lab reset to seed state. Database: {config.DATABASE_URL}")


def reset_via_api(url):
    req = urllib.request.Request(url.rstrip("/") + "/api/lab/reset", method="POST", data=b"{}",
                                  headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        print(r.read().decode())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--via-api", action="store_true", help="call POST /api/lab/reset instead of resetting directly")
    p.add_argument("--url", default="http://127.0.0.1:8000", help="base URL when using --via-api")
    args = p.parse_args()
    if args.via_api:
        reset_via_api(args.url)
    else:
        reset_direct()
