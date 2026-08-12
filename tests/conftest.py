"""
conftest.py
-----------
Fixture compartida por toda la suite: limpia devices.db (y las carpetas
de capturas) antes y después de CADA test, para que ningún test dependa
del estado que dejó otro. Corre desde la raíz del proyecto:

    pytest
"""

import os
import shutil
import pytest

DB_FILE = "devices.db"
DIRS_TO_CLEAN = ["captures", "live_captures"]


@pytest.fixture(autouse=True)
def clean_state():
    _remove_state()
    yield
    _remove_state()


def _remove_state():
    if os.path.exists(DB_FILE):
        os.remove(DB_FILE)
    for d in DIRS_TO_CLEAN:
        if os.path.exists(d):
            shutil.rmtree(d, ignore_errors=True)
