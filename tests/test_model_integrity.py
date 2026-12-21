"""PS-08: a saved model is only unpickled after its hash matches model_hashes.json."""

import json
import pickle
import sys

import pytest

import conftest  # noqa: F401  (puts the project on sys.path)

ML_DIR = conftest.PROJECT_DIR / "ml"
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

import model_integrity as mi  # noqa: E402


class _Marker:
    """Unpickling this object creates a file, so a test can see whether pickle code ran."""

    def __init__(self, path):
        self.path = str(path)

    def __reduce__(self):
        return (_touch, (self.path,))


def _touch(path):
    open(path, "w").close()
    return "loaded"


def _write_model(directory, name, marker):
    path = directory / name
    path.write_bytes(pickle.dumps(_Marker(marker)))
    return path


def _manifest_for(directory, *names):
    manifest = directory / "hashes.json"
    manifest.write_text(json.dumps({n: mi.sha256_hex((directory / n).read_bytes()) for n in names}))
    return manifest


def test_the_committed_models_match_the_committed_hashes():
    assert mi.check_manifest() == []


def test_every_model_file_is_listed():
    assert set(mi.read_manifest()) == set(mi.MODEL_FILES)
    assert all(len(h) == 64 for h in mi.read_manifest().values())


def test_a_matching_file_loads(tmp_path):
    marker = tmp_path / "ran"
    path = _write_model(tmp_path, "m.pkl", marker)
    manifest = _manifest_for(tmp_path, "m.pkl")
    assert mi.load_verified(path, manifest) == "loaded"
    assert marker.exists()  # the control: this pickle does run code when it is allowed to load


def test_a_changed_file_is_refused_and_its_code_never_runs(tmp_path):
    marker = tmp_path / "ran"
    path = _write_model(tmp_path, "m.pkl", marker)
    manifest = _manifest_for(tmp_path, "m.pkl")
    # An attacker swaps in a different pickle (same name) after the hashes were recorded.
    evil_marker = tmp_path / "evil_ran"
    path.write_bytes(pickle.dumps(_Marker(evil_marker)))
    with pytest.raises(mi.ModelIntegrityError, match="does not match"):
        mi.load_verified(path, manifest)
    assert not evil_marker.exists() and not marker.exists()


def test_one_changed_byte_is_enough(tmp_path):
    path = _write_model(tmp_path, "m.pkl", tmp_path / "ran")
    manifest = _manifest_for(tmp_path, "m.pkl")
    data = bytearray(path.read_bytes())
    data[-2] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(mi.ModelIntegrityError):
        mi.load_verified(path, manifest)


def test_a_file_with_no_recorded_hash_is_refused(tmp_path):
    marker = tmp_path / "ran"
    path = _write_model(tmp_path, "other.pkl", marker)
    manifest = _manifest_for(tmp_path)  # lists nothing
    with pytest.raises(mi.ModelIntegrityError, match="no recorded hash"):
        mi.load_verified(path, manifest)
    assert not marker.exists()


def test_a_missing_or_broken_hash_list_is_refused(tmp_path):
    path = _write_model(tmp_path, "m.pkl", tmp_path / "ran")
    with pytest.raises(mi.ModelIntegrityError):
        mi.load_verified(path, tmp_path / "nope.json")
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2, 3]")
    with pytest.raises(mi.ModelIntegrityError):
        mi.load_verified(path, bad)
    bad.write_text("not json")
    with pytest.raises(mi.ModelIntegrityError):
        mi.load_verified(path, bad)


def test_a_missing_model_file_is_refused(tmp_path):
    with pytest.raises(mi.ModelIntegrityError, match="Cannot read"):
        mi.load_verified(tmp_path / "gone.pkl", _manifest_for(tmp_path))


def test_hash_case_does_not_matter(tmp_path):
    path = _write_model(tmp_path, "m.pkl", tmp_path / "ran")
    manifest = tmp_path / "hashes.json"
    manifest.write_text(json.dumps({"m.pkl": mi.sha256_hex(path.read_bytes()).upper()}))
    assert mi.load_verified(path, manifest) == "loaded"


def test_update_then_check_round_trip(tmp_path):
    names = ("a.pkl", "b.pkl")
    for n in names:
        _write_model(tmp_path, n, tmp_path / f"{n}.ran")
    manifest = tmp_path / "hashes.json"
    written = mi.write_manifest(tmp_path, manifest, names)
    assert set(written) == set(names)
    assert mi.check_manifest(tmp_path, manifest, names) == []
    (tmp_path / "b.pkl").write_bytes(b"changed")
    problems = mi.check_manifest(tmp_path, manifest, names)
    assert len(problems) == 1 and problems[0].startswith("b.pkl")


def test_the_real_loaders_refuse_a_changed_model(tmp_path, monkeypatch):
    """The URL model loader goes through the check: a file of that name with other bytes is refused."""
    import preprocess

    fake = tmp_path / "phishing_model.pkl"
    marker = tmp_path / "ran"
    fake.write_bytes(pickle.dumps(_Marker(marker)))
    # preprocess imports the module as ml.model_integrity, so match on the base class and the message
    # rather than on this file's copy of the exception class.
    with pytest.raises(RuntimeError, match="does not match its recorded hash"):
        preprocess.load_url_model(fake)
    assert not marker.exists()
    assert preprocess.load_url_model() is not None  # the real file still loads
