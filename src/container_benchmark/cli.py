"""Isolated protocol interoperability and native-TUN measurements."""

from __future__ import annotations

import signal
import sys
import unittest


def _interrupt(*_):
    raise KeyboardInterrupt("benchmark interrupted")


def main(argv=None):
    values = list(sys.argv[1:] if argv is None else argv)
    if values == ["self-test"]:
        from .paths import BENCHMARK_ROOT

        suite = unittest.defaultTestLoader.discover(str(BENCHMARK_ROOT / "tests"))
        result = unittest.TextTestRunner(verbosity=1).run(suite)
        return 0 if result.wasSuccessful() and result.testsRun else 1
    if values and values[0] == "matrix":
        from .matrix import main as execute
    elif values and values[0] == "kernel-restart":
        from .windows_kernel_restart import main as execute
    elif values and values[0] == "interop":
        from .interop.mihomo_interop import main as execute
    else:
        print(
            "usage: container-benchmark {matrix,interop,kernel-restart,self-test}",
            file=sys.stderr,
        )
        return 0 if values in (["--help"], ["-h"]) else 2

    previous = signal.signal(signal.SIGTERM, _interrupt)
    try:
        return execute(values[1:])
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError) as error:
        print(f"container-benchmark: {error}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
