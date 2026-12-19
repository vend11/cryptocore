"""Главный раннер тестов CryptoCore: весь набор одной командой (TEST-8).

Запуск:
    python tests/run_tests.py             # unit + integration + vectors
    python tests/run_tests.py --perf      # + производительность и большие файлы
    python tests/run_tests.py -- -k gcm   # произвольные аргументы pytest

Эквивалент: просто `pytest` (наборы заданы в pytest.ini, testpaths).
"""
import argparse
import os
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
DEFAULT_DIRS = ("unit", "integration", "vectors")


def run_all_tests(perf=False, extra_args=()):
    """Запускает все тесты через pytest; возвращает True при успехе."""
    import pytest

    dirs = [str(TESTS_DIR / d) for d in DEFAULT_DIRS]
    if perf:
        os.environ["CRYPTOCORE_SLOW_TESTS"] = "1"
        dirs.append(str(TESTS_DIR / "performance"))
    code = pytest.main(["-v", *dirs, *extra_args])
    return code == 0


def main():
    parser = argparse.ArgumentParser(description="CryptoCore test runner")
    parser.add_argument("--perf", action="store_true",
                        help="включить тесты производительности (CRYPTOCORE_SLOW_TESTS=1)")
    parser.add_argument("pytest_args", nargs="*",
                        help="аргументы pytest после разделителя --")
    args = parser.parse_args()
    ok = run_all_tests(perf=args.perf, extra_args=args.pytest_args)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
