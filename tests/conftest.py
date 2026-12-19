"""Общая настройка тестов: путь к src/ и запуск CLI без установки пакета."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def _base_env(extra):
    """Окружение для subprocess: PYTHONPATH всегда указывает на src/."""
    env = os.environ.copy()
    pythonpath = str(SRC)
    if env.get("PYTHONPATH"):
        pythonpath += os.pathsep + env["PYTHONPATH"]
    env["PYTHONPATH"] = pythonpath
    if extra:
        env.update(extra)
    return env


@pytest.fixture
def run_cli():
    """Запускает CLI отдельным процессом; работает и без pip install."""
    def run(*argv, stdin=None, env=None):
        return subprocess.run(
            [sys.executable, "-m", "cryptocore.main", *argv],
            input=stdin, capture_output=True, env=_base_env(env))
    return run
