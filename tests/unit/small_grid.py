"""primary_test without its stop on a grid other than 30 cells, for synthetic runs with a smaller grid."""
import types
from pathlib import Path

from iomt.analysis import primary_test


def small_grid_test() -> types.ModuleType:
    source, stop = Path(primary_test.__file__).read_text(encoding="utf-8"), "if len(grid) != 30:"
    assert source.count(stop) == 1
    module = types.ModuleType("primary_test_small_grid")
    exec(compile(source.replace(stop, "if len(grid) == 0:"), primary_test.__file__, "exec"), module.__dict__)
    return module
