"""Checks a saved model file against a recorded SHA-256 before it is loaded.

The models are pickle files, and loading a pickle runs whatever code it holds. So a model file that
someone replaced in the repo, the image or a mounted folder would run code at startup. `load_verified`
reads the file once, compares its hash with the one in `model_hashes.json`, and only then unpickles those
same bytes (so the file cannot change between the check and the load).

This catches a file that was changed after the hashes were committed. It does not help if someone changes
both the model and `model_hashes.json` in the same commit; that still needs a code review.

After retraining, regenerate the hashes and commit them with the new models:

    python phishing-detector/ml/model_integrity.py --update
    python phishing-detector/ml/model_integrity.py --check     # also run by the tests
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import sys
from pathlib import Path

import joblib

ML_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = ML_DIR / "model_hashes.json"
MODEL_FILES = (
    "phishing_model.pkl",
    "email_phishing_model.pkl",
    "email_phishing_model_xgb.pkl",
    "email_vectorizer.pkl",
)


class ModelIntegrityError(RuntimeError):
    """A model file is missing from the manifest or does not match its recorded hash."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_manifest(manifest_path: Path | str = MANIFEST_PATH) -> dict[str, str]:
    try:
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ModelIntegrityError(f"Cannot read the model hash list {manifest_path}: {exc}") from exc
    if not isinstance(manifest, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in manifest.items()):
        raise ModelIntegrityError(f"{manifest_path} must map file names to SHA-256 hex strings")
    return manifest


def verify_bytes(name: str, data: bytes, manifest_path: Path | str = MANIFEST_PATH) -> None:
    expected = read_manifest(manifest_path).get(name)
    if expected is None:
        raise ModelIntegrityError(f"{name} has no recorded hash in {Path(manifest_path).name}; refusing to load it")
    if not hmac.compare_digest(sha256_hex(data), expected.lower()):
        raise ModelIntegrityError(f"{name} does not match its recorded hash; refusing to load it (it may have been changed)")


def load_verified(path: Path | str, manifest_path: Path | str = MANIFEST_PATH):
    """Load a model file only if its bytes match the recorded hash for its file name."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ModelIntegrityError(f"Cannot read model file {path}: {exc}") from exc
    verify_bytes(path.name, data, manifest_path)
    return joblib.load(io.BytesIO(data))


def write_manifest(ml_dir: Path | str = ML_DIR, manifest_path: Path | str = MANIFEST_PATH, names=MODEL_FILES) -> dict[str, str]:
    manifest = {name: sha256_hex((Path(ml_dir) / name).read_bytes()) for name in names}
    Path(manifest_path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def check_manifest(ml_dir: Path | str = ML_DIR, manifest_path: Path | str = MANIFEST_PATH, names=MODEL_FILES) -> list[str]:
    """Return a list of problems (empty when every model file matches)."""
    problems = []
    for name in names:
        try:
            verify_bytes(name, (Path(ml_dir) / name).read_bytes(), manifest_path)
        except (ModelIntegrityError, OSError) as exc:
            problems.append(f"{name}: {exc}")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Record or check the SHA-256 of the saved model files.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--update", action="store_true", help="write model_hashes.json from the current model files")
    mode.add_argument("--check", action="store_true", help="exit 1 if any model file does not match model_hashes.json")
    args = parser.parse_args(argv)
    if args.update:
        for name, digest in write_manifest().items():
            print(f"{digest}  {name}")
        return 0
    problems = check_manifest()
    for problem in problems:
        print(problem, file=sys.stderr)
    print("All model files match." if not problems else "Model check failed.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
