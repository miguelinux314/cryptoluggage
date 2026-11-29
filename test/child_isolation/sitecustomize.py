"""Run at the start of every Python process the tests start (isolated_env puts this directory first in PYTHONPATH):
keeps that process off the real security hardware too, see ../hardware_isolation.py, and gives it the tests' scratch
account home, see ../account_home_isolation.py."""
import importlib.machinery
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.realpath(__file__))


def _load(name, spec):
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _run_shadowed_sitecustomize():
    """The sitecustomize that this one hides (the distribution's, or one the caller put in PYTHONPATH) still runs."""
    elsewhere = [entry for entry in sys.path if os.path.realpath(entry or os.curdir) != _HERE]
    spec = importlib.machinery.PathFinder.find_spec("sitecustomize", elsewhere)
    if spec is not None and spec.loader is not None:
        _load("_shadowed_sitecustomize", spec)


# First the hidden one, so that an audit hook it adds sees every event before ours can refuse it.
try:
    _run_shadowed_sitecustomize()
finally:
    # Under its own name, so that a later `import hardware_isolation` gets this same installed module.
    for _name in ("hardware_isolation", "account_home_isolation"):
        _load(_name, importlib.util.spec_from_file_location(
            _name, os.path.join(os.path.dirname(_HERE), _name + ".py"))).install()
