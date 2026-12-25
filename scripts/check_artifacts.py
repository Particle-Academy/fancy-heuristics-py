"""Inspect both artifacts and import the wheel in a clean dependency-free venv."""

from __future__ import annotations

import json
import os
import subprocess
import tarfile
import tempfile
import tomllib
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text())
    version = metadata["project"]["version"]
    assert metadata["project"]["dependencies"] == []
    (wheel,) = (ROOT / "dist").glob(f"fancy_heuristics-{version}-*.whl")
    (source,) = (ROOT / "dist").glob(f"fancy_heuristics-{version}.tar.gz")
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        assert "fancy_heuristics/py.typed" in names
        licence = next(name for name in names if name.endswith("/licenses/LICENSE"))
        assert archive.read(licence) == (ROOT / "LICENSE").read_bytes()
        dist_metadata = archive.read(next(name for name in names if name.endswith("/METADATA"))).decode()
        assert "Requires-Dist:" not in dist_metadata
        assert "Requires-Python: >=3.11" in dist_metadata
    with tarfile.open(source) as archive:
        names = archive.getnames()
        for name in [
            "LICENSE",
            "README.md",
            "AGENTS.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            "src/fancy_heuristics/py.typed",
        ]:
            assert any(path.endswith("/" + name) for path in names), name
    with tempfile.TemporaryDirectory(prefix="heuristics-wheel-") as temporary:
        root = Path(temporary)
        environment = root / "venv"
        venv.EnvBuilder(with_pip=True).create(environment)
        executable = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = {key: value for key, value in os.environ.items() if key not in ["PYTHONPATH", "PYTHONHOME"]}
        subprocess.run(
            [str(executable), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
            cwd=root,
            env=env,
            check=True,
        )
        check = """import importlib.metadata as md, json, pathlib
import fancy_heuristics as h
assert h.__version__ == md.version("fancy-heuristics")
assert md.requires("fancy-heuristics") in (None, [])
assert pathlib.Path(h.__file__).is_relative_to(pathlib.Path(__import__("sys").prefix))
for store in [h.MemoryStore(), h.SQLiteStore(":memory:")]:
    engine=h.Heuristics(store, clock=lambda:1717000000000)
    assert engine.ingest({"siteKey":"wheel","events":[{"kind":"pageview","path":"/reset-password/short"}]}).accepted==1
    assert next(iter(store.iter_events()))["path"]=="/reset-password/:token"
    assert h.redact_url("https://example.com/invites/short?secret")=="https://example.com/invites/:token"
    store.close()
print(json.dumps({"version":h.__version__,"runtime_requirements":md.requires("fancy-heuristics")}))
"""
        subprocess.run([str(executable), "-I", "-c", check], cwd=root, env=env, check=True)
    print(
        json.dumps({"version": version, "wheel": wheel.name, "sdist": source.name, "zero_runtime_dependencies": True})
    )


if __name__ == "__main__":
    main()
