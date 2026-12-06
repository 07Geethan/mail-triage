"""Build the public dashboard using only the bundled fictional samples."""

import json
from shutil import copyfile

from .analyzer import analyze
from .server import ASSETS, ROOT, SAMPLES


def build_demo(destination):
    reports = destination / "samples"
    reports.mkdir(parents=True, exist_ok=True)
    for route, (source, _) in ASSETS.items():
        if route == "/":
            html = (ROOT / source).read_text(encoding="utf-8")
            (destination / "index.html").write_text(
                html.replace('data-mode="local"', 'data-mode="demo"', 1), encoding="utf-8"
            )
        else:
            copyfile(ROOT / source, destination / route.lstrip("/"))
    for name in sorted(SAMPLES):
        report = analyze((ROOT / "samples" / name).read_bytes(), name)
        (reports / f"{name}.json").write_text(json.dumps(report), encoding="utf-8")


if __name__ == "__main__":
    build_demo(ROOT / "dist")
