"""Package explicitly listed source and synthetic examples for local handoff."""
from hashlib import sha256
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[2]
PATTERNS = (
    "backend/app/**/*.py", "backend/tests/*.py", "backend/tests/*.json", "backend/tests/*.ps1",
    "backend/requirements*.txt", "backend/constraints-windows.txt",
    "frontend/src/**/*", "frontend/public/**/*", "frontend/package*.json", "frontend/tsconfig*.json",
    "frontend/index.html", "frontend/vite.config.ts", "knowledge_base/articles.json", "lab/response.json",
    "README.md", ".gitignore", ".github/workflows/offline-verification.yml", "Dockerfile", "docker-compose.yml",
    "docs/evidence-*.md", "docs/evidence-pilot-results.json", "docs/evidence-ml-smoke.json", "docs/saved-evidence-upgrade.md",
    "docs/samples/review-*", "datasets/evidence-*",
)


def main():
    files = sorted({path for pattern in PATTERNS for path in ROOT.glob(pattern)
                    if path.is_file() and path.resolve().is_relative_to(ROOT)})
    manifest = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in files}
    output = ROOT / "runtime" / "cyberguard-saved-evidence.zip"
    output.parent.mkdir(exist_ok=True)
    staged = output.with_suffix(".zip.tmp")
    with ZipFile(staged, "w", ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.relative_to(ROOT).as_posix())
        archive.writestr("SOURCE-MANIFEST.json", json.dumps(manifest, sort_keys=True, indent=2))
    with ZipFile(staged) as archive:
        assert archive.testzip() is None
        for name, expected in manifest.items():
            assert sha256(archive.read(name)).hexdigest() == expected
    staged.replace(output)
    print(json.dumps({"package": str(output), "files": len(files),
                      "source_manifest_sha256": sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()}))


if __name__ == "__main__":
    main()

