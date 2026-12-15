"""Derive a timing variant of a scenario pack: same anchors, other cadence.

A defense's score can depend on how evenly an attacker acted, not only on
what they did. This tool re-emits a pack under another timing model while
keeping everything the sources publish: phase totals, first/last-seen
offsets, dated keypoints, the ladder and the benign floor. Only the
interior cadence of each phase changes, which is the part the sources
never describe anyway.

The variant is a sibling pack directory with a new id (`<id>-<suffix>`,
schema-valid), the same content files byte for byte, the same fidelity
contract, and the pack schema beside it so the emitter's load-time gate
still applies. It is meant to be generated on demand (`.dwb/variants/`),
not committed.

    python3 tools/variant.py --pack packs/hf-2026-07 \\
        --timing anchored-jitter-burst-v1 --suffix burst --out .dwb/variants
    python3 tools/shakedown.py --pack .dwb/variants/hf-2026-07-burst \\
        --packages core --scopes all --controls ...

What each variant claims: exactly the base pack's fidelity claims, under
the timing model named in its scenario.yaml. Nothing else.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.emitter import load_pack  # noqa: E402
from engine.timing import MODELS  # noqa: E402
from scorer.receipts import sha256_file  # noqa: E402

CONTENT = ("behaviors.yaml", "attack.yaml", "benign.yaml", "fidelity.yaml")
SCHEMAS = ("pack.schema.json", "stream.schema.json")
SUFFIX = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")


def _retitle(text: str, new_id: str, timing: str, suffix: str) -> str | None:
    """Line-level edit, so the pack's own header comments survive. Returns
    None when the scenario does not use the standard layout."""
    body, n_model = re.subn(r"(?m)^timing_model:[^\n]*$", f"timing_model: {timing}", text)
    body, n_id = re.subn(r"(?m)^  id: [^\n]*$", f"  id: {new_id}", body)
    body, n_title = re.subn(r"(?m)^  title: ([^\n]*)$",
                            lambda m: f"  title: {m.group(1).strip()} - {suffix} timing variant",
                            body)
    return body if (n_model, n_id, n_title) == (1, 1, 1) else None


def derive(pack_dir: Path, timing: str, suffix: str, out_root: Path) -> Path:
    pack_dir, out_root = Path(pack_dir).resolve(), Path(out_root).resolve()
    base = load_pack(pack_dir)                       # fail on a broken source pack
    base_id = base["meta"]["id"]
    if timing not in MODELS:
        raise SystemExit(f"unknown timing model {timing!r}; choose from {', '.join(MODELS)}")
    if not SUFFIX.fullmatch(suffix):
        raise SystemExit(f"suffix {suffix!r}: lower-case letters, digits and '-' only")
    missing = [name for name in CONTENT if not (pack_dir / name).exists()]
    if missing:
        raise SystemExit(f"{pack_dir} does not declare existing {', '.join(missing)}")
    if base["meta"]["id"].endswith(f"-{suffix}") or base.get("timing_model") == timing:
        raise SystemExit(f"{pack_dir.name} already is a '{suffix}' / {timing} pack")

    new_id = f"{base['meta']['id']}-{suffix}"
    text = (pack_dir / "scenario.yaml").read_text(encoding="utf-8")
    body = _retitle(text, new_id, timing, suffix)
    if body is None:                                 # non-standard layout: re-dump
        base["meta"]["id"] = new_id
        base["meta"]["title"] = f"{base['meta']['title']} - {suffix} timing variant"
        base["timing_model"] = timing
        body = yaml.safe_dump(base, sort_keys=False, allow_unicode=True)
    header = (f"# GENERATED VARIANT of {pack_dir.name} - do not edit by hand.\n"
              f"# Same published anchors, phase totals and keypoints as\n"
              f"# {base_id}; only the interior cadence differs\n"
              f"# (timing_model: {timing}). Re-derive with tools/variant.py.\n")

    out = out_root / new_id
    out.mkdir(parents=True, exist_ok=True)
    (out / "scenario.yaml").write_text(header + body, encoding="utf-8")
    for name in CONTENT:
        shutil.copyfile(pack_dir / name, out / name)
    # load_pack validates against the schema beside the pack; a source that
    # sits elsewhere falls back to the repo's own copy
    schema_src = pack_dir.parent / "_schema"
    if not (schema_src / "pack.schema.json").exists():
        schema_src = ROOT / "packs" / "_schema"
    (out_root / "_schema").mkdir(parents=True, exist_ok=True)
    for name in SCHEMAS:
        shutil.copyfile(schema_src / name, out_root / "_schema" / name)

    pack = load_pack(out)
    want = dict(base, meta=dict(base["meta"], id=new_id,
                                title=pack["meta"]["title"]), timing_model=timing)
    if pack != want:
        raise SystemExit("variant drifted from its base pack beyond id / title / timing")

    manifest = {
        "variant_of": base["meta"]["id"], "id": new_id,
        "timing_model": timing, "base_timing_model": base.get("timing_model"),
        "source": {name: sha256_file(pack_dir / name)
                   for name in ("scenario.yaml", *CONTENT)},
        "variant_scenario_sha256": sha256_file(out / "scenario.yaml"),
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (out / "variant.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pack", required=True, type=Path)
    ap.add_argument("--timing", default="anchored-jitter-burst-v1", choices=MODELS)
    ap.add_argument("--suffix", default="burst")
    ap.add_argument("--out", type=Path, default=Path(".dwb/variants"))
    args = ap.parse_args(argv)
    out = derive(args.pack, args.timing, args.suffix, args.out)
    print(f"variant -> {out} (timing_model: {args.timing})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
