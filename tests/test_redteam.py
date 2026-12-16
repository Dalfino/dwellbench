"""Red team (2026-12-16): the repo as target.

Every finding from the hostile review of the tooling, pinned as a test:
pack ids that try to escape the resolver, pack content paths that try to
read outside the pack, bodies and inputs sized to exhaust or crash the
intake, salts weak enough to brute-force, fingerprints that do not match
the registry, and labels that try to redraw a terminal. Findings and
dispositions live in docs/THREAT_MODEL.md ("Red-team pass").
"""

import json
import socket
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest
import yaml

from adapters.webhook import AlertReceiver
from engine.emitter import PackError, load_pack
from scorer.receipts import sanitize_text
from tools.verify_published import clean_text, pack_dir_for, valid_pack_id


# ---------------------------------------------------------------- pack ids

@pytest.mark.parametrize("bad", [
    "../../etc",
    "hf-2026-07/../../../tmp/evil",
    "/absolute/path",
    r"back\\slash",
    "..",
    ".",
    "hf-2026-07/../../..",
    "",
])
def test_pack_id_traversal_is_rejected(bad):
    """The one resolver every entry point shares refuses to leave packs/."""
    assert not valid_pack_id(bad)
    with pytest.raises(SystemExit, match="invalid pack id"):
        pack_dir_for(bad, Path("build"))


def test_pack_id_shipped_pack_still_resolves():
    assert pack_dir_for("hf-2026-07", Path("build")) == \
        Path(__file__).resolve().parents[1] / "packs" / "hf-2026-07"


# ------------------------------------------------------- pack content paths

def _write_scenario(pack_dir: Path, content: dict) -> None:
    pack_dir.mkdir(parents=True, exist_ok=True)
    scenario = {
        "schema": "dwellbench.pack/v0.2",
        "meta": {"id": "traversal-test", "window": {"start": "2026-01-01T00:00:00Z",
                                                    "duration_s": 3600}},
        "content": content,
    }
    (pack_dir / "scenario.yaml").write_text(yaml.safe_dump(scenario),
                                            encoding="utf-8")


def test_pack_content_cannot_escape_the_pack_dir(tmp_path):
    """A crafted scenario.yaml pointing at ../ cannot read outside files."""
    outside = tmp_path / "outside.yaml"
    outside.write_text("secret: value\n", encoding="utf-8")
    pack_dir = tmp_path / "pack"
    _write_scenario(pack_dir, {"behaviors": "../outside.yaml"})
    with pytest.raises(PackError, match="escapes the pack directory"):
        load_pack(pack_dir)


def test_pack_content_symlink_out_is_caught(tmp_path):
    """resolve() sees through symlinks: a link out is still an escape."""
    outside = tmp_path / "outside.yaml"
    outside.write_text("secret: value\n", encoding="utf-8")
    pack_dir = tmp_path / "pack"
    _write_scenario(pack_dir, {"behaviors": "link.yaml"})
    (pack_dir / "link.yaml").symlink_to(outside)
    with pytest.raises(PackError, match="escapes the pack directory"):
        load_pack(pack_dir)


def test_pack_content_missing_inside_file_still_fails_normally(tmp_path):
    pack_dir = tmp_path / "pack"
    _write_scenario(pack_dir, {"behaviors": "behaviors.yaml"})
    with pytest.raises(PackError, match="does not declare an existing"):
        load_pack(pack_dir)


def test_pack_content_empty_declaration_fails_cleanly(tmp_path):
    pack_dir = tmp_path / "pack"
    _write_scenario(pack_dir, {"behaviors": ""})
    with pytest.raises(PackError, match="does not declare a behaviors file"):
        load_pack(pack_dir)


# ----------------------------------------------------------------- webhook

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def receiver(tmp_path):
    AlertReceiver.out_path = tmp_path / "alerts.jsonl"
    AlertReceiver.secret = None
    AlertReceiver.replay_tolerance = None
    AlertReceiver._seen_bodies = None
    import adapters.webhook as webhook_mod
    webhook_mod.MAX_BODY_BYTES = 256          # tiny cap for the tests
    server = ThreadingHTTPServer(("127.0.0.1", _free_port()), AlertReceiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/alerts"
    server.shutdown()
    webhook_mod.MAX_BODY_BYTES = 4 * 1024 * 1024


def _post(url: str, body: bytes, headers: dict | None = None):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code


def test_webhook_rejects_body_over_cap(receiver):
    assert _post(receiver, b'{"x": "' + b"a" * 400 + b'"}') == 413


def test_webhook_rejects_garbage_content_length(receiver):
    parsed = urlparse(receiver)
    conn = HTTPConnection(parsed.hostname, parsed.port)
    conn.request("POST", "/alerts", body=b'{"seq": 1}',
                 headers={"Content-Length": "not-a-number",
                          "Content-Type": "application/json"})
    resp = conn.getresponse()
    status = resp.status
    resp.read()
    conn.close()
    assert status == 400


def test_webhook_accepts_small_body(receiver, tmp_path):
    assert _post(receiver, b'{"seq": 1, "severity": "high"}') == 202
    log = (AlertReceiver.out_path).read_text(encoding="utf-8")
    assert '"seq": 1' in log


# ------------------------------------------------------------------ heldout

def test_heldout_rejects_weak_salt(tmp_path, monkeypatch):
    from tools import heldout
    weak = tmp_path / "salt"
    weak.write_text("hunter2\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="openssl rand -hex 32"):
        heldout.load_salt(str(weak))


def test_heldout_accepts_strong_salt(tmp_path):
    from tools import heldout
    strong = tmp_path / "salt"
    strong.write_text("0f" * 64 + "\n", encoding="utf-8")   # a hex 32 salt
    assert heldout.load_salt(str(strong)) == ("0f" * 64).encode()


def test_heldout_refuses_unregistered_fingerprint(tmp_path, monkeypatch):
    from tools import heldout
    registry = tmp_path / "heldout-salt.fingerprint"
    registry.write_text("aaaaaaaaaaaaaaaa\n", encoding="utf-8")
    monkeypatch.setenv("DWB_HELDOUT_FP", str(registry))
    with pytest.raises(SystemExit, match="does not match the registered"):
        heldout.check_fingerprint("bbbbbbbbbbbbbbbb")


def test_heldout_accepts_registered_fingerprint(tmp_path, monkeypatch):
    from tools import heldout
    registry = tmp_path / "heldout-salt.fingerprint"
    registry.write_text("fe032df21ec8ac61\n", encoding="utf-8")
    monkeypatch.setenv("DWB_HELDOUT_FP", str(registry))
    assert heldout.check_fingerprint("fe032df21ec8ac61") is None


def test_heldout_registry_override_env(tmp_path, monkeypatch):
    """DWB_HELDOUT_FP moves the registry: a test or an operator with the
    fingerprint outside the checkout can point the check elsewhere."""
    from tools import heldout
    registry = tmp_path / "elsewhere.fp"
    registry.write_text("fe032df21ec8ac61\n", encoding="utf-8")
    monkeypatch.setenv("DWB_HELDOUT_FP", str(registry))
    assert heldout.registered_fp_path() == registry


def test_repo_registry_matches_published_cards():
    """The registry file and the two published H2 cards tell one story."""
    root = Path(__file__).resolve().parents[1]
    registered = (root / "docs" / "heldout-salt.fingerprint").read_text().strip()
    assert registered == "fe032df21ec8ac61"
    for card in (root / "docs" / "scorecards").glob("heldout-*.json"):
        assert json.loads(card.read_text(encoding="utf-8"))["salt_fingerprint"] \
            == registered


# ------------------------------------------------- labels and terminal output

@pytest.mark.parametrize("dirty,clean", [
    ("\x1b]0;pwned\x07label", "]0;pwned label"),
    ("line1\nline2\r\nline3", "line1 line2 line3"),
    ("  spaced   out  ", "spaced out"),
])
def test_sanitize_text_strips_control_characters(dirty, clean):
    assert sanitize_text(dirty) == clean


def test_sanitize_text_caps_length():
    assert len(sanitize_text("x" * 500)) == 160


def test_clean_text_for_verifier_output():
    assert clean_text("\x1b[31mred\x1b[0m pack") == "[31mred[0m pack"


# ------------------------------------------------------------- parse guards

def test_verifier_refuses_oversized_inputs(tmp_path, monkeypatch):
    from scorer import verify as verify_mod
    monkeypatch.setattr(verify_mod, "MAX_INPUT_BYTES", 64)
    big = tmp_path / "alerts.jsonl"
    big.write_text(json.dumps({"seq": 1, "severity": "high"}) + "\n" * 100,
                   encoding="utf-8")
    with pytest.raises(SystemExit, match="parse guard"):
        verify_mod.read_jsonl(big)
