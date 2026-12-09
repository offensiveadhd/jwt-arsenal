"""Shared pytest fixtures for jwt-arsenal.

Starts the bundled vulnerable lab in-process on an ephemeral port and exposes the
repo's scripts on sys.path so tests can import or subprocess them.
"""
import os
import sys
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LAB_DIR = os.path.join(ROOT, "lab")
SCRIPTS_DIR = os.path.join(ROOT, "skills", "jwt-arsenal", "scripts")

for p in (LAB_DIR, SCRIPTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)


@pytest.fixture(scope="session")
def scripts_dir():
    return SCRIPTS_DIR


@pytest.fixture(scope="session")
def lab():
    """Start the lab once per test session; yield its base URL."""
    import jwt_lab
    server, base_url, thread = jwt_lab.start_lab(port=0)
    try:
        yield base_url
    finally:
        stop = getattr(jwt_lab, "stop_lab", None)
        if stop:
            stop(server)
        else:
            server.shutdown()
