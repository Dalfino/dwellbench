"""Behavior content: turn a pack's behavior definitions into event bodies.

A behavior is one trace an action leaves in one telemetry source. This
module loads the three content files of a pack (behaviors.yaml: policy,
placeholders, logsource taxonomy, presets, keypoints, ladder; attack.yaml;
benign.yaml) and renders a behavior into one event body.

Values in `fields`:

    "text {token}"          a placeholder is filled from the seeded RNG
    [a, b, c]               one seeded choice
    {list: [a, b]}          a real list value
    "$pool:name"            one draw from a pool defined in behaviors.yaml
    "$quote"                the behavior's published quote, run through the
                            substitution table
    "$quote_head" / "$quote_tail"   the part of the quote before " #" /
                            after `tail_sep`

Provenance is a property of each behavior and is never inferred:

    verbatim   the command / code / identifier is published by the source
    modeled    derived from the source's prose
    synthetic  benign hum, not from any source

Time gates. A behavior may declare `not_before`, either a wall-clock stamp
("MM-DD HH:MM") or the id of a keypoint: "no earlier than that keypoint's
drawn time". A behavior that a keypoint pins is never drawn as a fill event
before its keypoint. `Content.floor` returns the binding gate.
"""

from __future__ import annotations

import base64
import random
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

TOKEN = re.compile(r"\{([a-z][a-z0-9_-]*)(?::([^}]*))?\}")
HEX_CHARS = "0123456789abcdef"
ALNUM_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
PROV_ATTACK = ("verbatim", "modeled")
PROV_BENIGN = "synthetic"
SCHEMAS = {"behaviors.yaml": "dwellbench.behaviors/v0.2",
           "attack.yaml": "dwellbench.attack/v0.2",
           "benign.yaml": "dwellbench.benign/v0.2"}


class ContentError(Exception):
    """Malformed content: an unknown preset, pool, behavior, keypoint, rung
    or placeholder, a broken time gate, or a schema that is not v0.2."""


def to_offset(window_start: datetime, when: str) -> int:
    """Seconds from the campaign start for a 'MM-DD HH:MM' wall-clock stamp.

    Long-horizon packs span years, so an explicit 'YYYY-MM-DD HH:MM'
    stamp is also accepted and resolves to its absolute date; the plain
    'MM-DD HH:MM' form keeps resolving inside the window start's year,
    exactly as before."""
    for fmt in ("%m-%d %H:%M", "%Y-%m-%d %H:%M"):
        try:
            stamp = datetime.strptime(when.strip(), fmt).replace(
                tzinfo=window_start.tzinfo)
            if fmt == "%m-%d %H:%M":
                stamp = stamp.replace(year=int(window_start.year))
            return int((stamp - window_start).total_seconds())
        except ValueError:
            continue
    raise ContentError(f"unparseable timestamp {when!r}: want 'MM-DD HH:MM' "
                       f"or 'YYYY-MM-DD HH:MM'")


# --------------------------------------------------------------------- loading
def _walk_values(value, where: str, bad: list[str]) -> None:
    """Only `{list: [...]}` may appear as a mapping inside field values. A
    bare mapping there is nearly always an unquoted string holding ': '."""
    if isinstance(value, dict):
        if set(value) != {"list"}:
            shown = ", ".join(repr(k)[:60] for k in list(value)[:2])
            bad.append(f"{where}: field value parsed as a mapping ({shown}); "
                       f"quote the string")
            return
        value = value["list"]
    if isinstance(value, list):
        for item in value:
            _walk_values(item, where, bad)


class Content:
    """Loaded, validated behavior content of one pack."""

    def __init__(self, pack_dir: Path, window_start: datetime | None = None,
                 window_s: int | None = None, attack_used: bool = True):
        pack_dir = Path(pack_dir)
        self.attack_used = attack_used
        docs = {}
        for name, schema in SCHEMAS.items():
            path = pack_dir / name
            if not path.exists():
                raise ContentError(f"pack is missing {name}")
            docs[name] = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.cfg = docs["behaviors.yaml"]
        self.attack = docs["attack.yaml"]["behaviors"]
        self.benign = docs["benign.yaml"]
        self.docs = docs
        self.pack_dir = pack_dir
        self.presets = {**(self.benign.get("presets") or {}),
                        **(self.cfg.get("presets") or {})}
        self.pools = self.cfg.get("pools") or {}
        self.static = self.cfg.get("placeholders") or {}
        self.substitutions = [tuple(x) for x in self.cfg.get("substitutions") or []]
        self.keypoints = self.cfg.get("keypoints") or []
        self.ladder = self.cfg.get("ladder") or []
        self.by_id = {}
        for b in self.attack + self.benign["behaviors"]:
            if b["id"] in self.by_id:
                raise ContentError(f"duplicate behavior id {b['id']}")
            self.by_id[b["id"]] = b
        self.start = window_start
        self.kp_t: dict[str, int] = {}
        self._floor_cache: dict[str, int | None] = {}
        problems = self.lint(window_start, window_s)
        if problems:
            raise ContentError("content errors:\n  - " + "\n  - ".join(problems))

    # -- validation ----------------------------------------------------------
    def lint(self, window_start=None, window_s=None) -> list[str]:
        """Cross-reference check of the three content files. A pack that
        declares no attack events (pure-benign floor) skips the attack-only
        invariants - keypoint-gated fills and ladder pinning cannot fire on
        content that is never emitted."""
        attack_used = getattr(self, "attack_used", True)
        bad: list[str] = []
        for name, schema in SCHEMAS.items():
            got = self.docs[name].get("schema")
            if got != schema:
                bad.append(f"{name}: schema is {got!r}, want {schema!r}")
        packs = {doc.get("pack") for doc in self.docs.values()}
        if len(packs) != 1 or None in packs:
            bad.append(f"pack ids disagree across content files: {sorted(packs)}")
        sites = self.cfg.get("sites") or {}
        logsources = self.cfg.get("logsources") or {}
        rungs = [r["id"] for r in self.ladder]
        for behavior in self.attack + self.benign["behaviors"]:
            bid = behavior["id"]
            is_attack = behavior in self.attack
            # Benign hum is synthetic by definition; an attack behavior must
            # say for itself whether it is verbatim or modeled.
            prov = behavior.get("prov") or (None if is_attack else PROV_BENIGN)
            for key in ("site", "logsource"):
                if key not in behavior:
                    bad.append(f"{bid}: missing {key}")
            if behavior.get("site") not in sites:
                bad.append(f"{bid}: unknown site {behavior.get('site')!r}")
            if behavior.get("logsource") not in logsources:
                bad.append(f"{bid}: unknown logsource {behavior.get('logsource')!r}")
            if behavior.get("rung") and behavior["rung"] not in rungs:
                bad.append(f"{bid}: unknown rung {behavior['rung']!r}")
            want = PROV_ATTACK if is_attack else (PROV_BENIGN,)
            if prov not in want:
                bad.append(f"{bid}: prov {behavior.get('prov')!r} not in {want}")
            if is_attack and "phase" not in behavior:
                bad.append(f"{bid}: attack behavior without phase")
            preset = behavior.get("preset")
            if preset and preset not in self.presets:
                bad.append(f"{bid}: unknown preset {preset!r}")
            for field, value in {**(self.presets.get(preset) or {}),
                                 **(behavior.get("fields") or {})}.items():
                _walk_values(value, f"{bid}.{field}", bad)
            gate = behavior.get("not_before")
            if gate is not None and (attack_used or not is_attack):
                if str(gate)[:2].isdigit():
                    self._stamp(bid, gate, window_start, window_s, bad)
                elif str(gate) not in {kp["id"] for kp in self.keypoints}:
                    bad.append(f"{bid}: not_before names unknown keypoint {gate!r}")
        seen_kp: set[str] = set()
        for kp in self.keypoints:
            kid = kp.get("id", "?")
            if kp.get("behavior") not in self.by_id:
                bad.append(f"keypoint {kid}: unknown behavior")
                continue
            if self.by_id[kp["behavior"]].get("phase") != kp.get("phase"):
                bad.append(f"keypoint {kid}: phase differs from its behavior's")
            kinds = [k for k in ("when", "when_range", "with") if k in kp]
            if len(kinds) != 1:
                bad.append(f"keypoint {kid}: needs exactly one of when / when_range / with")
            for link in ("after", "with"):
                if link in kp and kp[link] not in seen_kp:
                    bad.append(f"keypoint {kid}: {link} names a keypoint that is "
                               f"not declared earlier ({kp[link]!r})")
            if "when" in kp:
                self._stamp(f"keypoint {kid}", kp["when"], window_start, window_s, bad)
            if "when_range" in kp and window_start is not None and window_s is not None:
                lo = to_offset(window_start, kp["when_range"][0])
                hi = to_offset(window_start, kp["when_range"][1])
                if not 0 <= lo <= hi <= window_s:
                    bad.append(f"keypoint {kid}: bracket {kp['when_range']} is not "
                               f"inside the window")
            seen_kp.add(kid)
        pinned = {kp["behavior"] for kp in self.keypoints}
        for rung in self.ladder:
            if attack_used and not any(self.by_id[b].get("rung") == rung["id"]
                                       for b in pinned):
                bad.append(f"rung {rung['id']}: no keypoint pins a behavior on "
                           f"this rung, so its first-seen time would be luck")
        for name, weight in (self.benign.get("mix") or {}).items():
            if name not in logsources:
                bad.append(f"benign mix: unknown logsource {name!r}")
            elif not any(b["logsource"] == name for b in self.benign["behaviors"]):
                bad.append(f"benign mix: no benign behavior for logsource {name!r}")
        return bad

    @staticmethod
    def _stamp(where: str, when, window_start, window_s, bad: list[str]) -> None:
        if not re.fullmatch(r"\d{2}-\d{2} \d{2}:\d{2}", str(when)):
            bad.append(f"{where}: time {when!r} is not MM-DD HH:MM")
            return
        if window_start is None or window_s is None:
            return
        try:
            offset = to_offset(window_start, str(when))
        except ValueError:
            bad.append(f"{where}: time {when!r} is not a valid stamp")
            return
        if not 0 <= offset <= window_s:
            bad.append(f"{where}: time {when!r} is outside the window")

    # -- time ----------------------------------------------------------------
    def resolve(self, window_start: datetime, rng: random.Random) -> "Content":
        """Draw this seed's keypoint times. Must run before any event is
        rendered or gated."""
        self.start = window_start
        self.kp_t = {}
        for kp in self.keypoints:
            if "with" in kp:
                t = self.kp_t[kp["with"]]
            elif "when" in kp:
                t = to_offset(window_start, kp["when"])
            else:
                lo, hi = (to_offset(window_start, x) for x in kp["when_range"])
                if "after" in kp:
                    # clamp: a chained keypoint's bracket may end before its
                    # anchor's draw range - the anchor then pins both, and a
                    # strict max() would hand randint an empty range
                    lo = min(max(lo, self.kp_t[kp["after"]]), hi)
                t = rng.randint(lo, hi)
            self.kp_t[kp["id"]] = t
        self._floor_cache = {}
        return self

    def floor(self, behavior: dict) -> int | None:
        """Earliest offset at which a fill event may take this behavior, or
        None when the source imposes no gate."""
        bid = behavior["id"]
        if bid in self._floor_cache:
            return self._floor_cache[bid]
        gate = behavior.get("not_before")
        floor = None
        if gate is not None:
            floor = self.kp_t[gate] if gate in self.kp_t else to_offset(self.start, gate)
        for kp in self.keypoints:
            if kp["behavior"] == bid:
                t = self.kp_t[kp["id"]]
                floor = t if floor is None else max(floor, t)
        self._floor_cache[bid] = floor
        return floor

    def attack_by_phase(self) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for b in self.attack:
            out.setdefault(b["phase"], []).append(b)
        return out

    def keypoints_by_phase(self) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for kp in self.keypoints:
            out.setdefault(kp["phase"], []).append(kp)
        return out

    # -- quotes ---------------------------------------------------------------
    def quote_text(self, behavior: dict) -> str:
        text = behavior.get("quote") or ""
        rules = self.substitutions + [tuple(x) for x in
                                      behavior.get("extra_substitutions") or []]
        for old, new in rules:
            text = text.replace(old, new)
        return text


# --------------------------------------------------------------------- tokens
def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(HEX_CHARS) for _ in range(n))


def _token(name: str, arg: str | None, rng: random.Random, static: dict) -> str:
    if name in static:
        return str(static[name])
    if name.startswith("hex"):
        return _hex(rng, int(name[3:] or 8))
    if name == "uuid":
        return str(uuid.UUID(int=rng.getrandbits(128)))
    if name == "n":
        lo, hi = (int(x) for x in (arg or "1,999").split(","))
        return str(rng.randint(lo, hi))
    if name == "blob":
        # Random bytes, never a real payload: a stand-in for encoded data.
        raw = bytes(rng.getrandbits(8) for _ in range(rng.randint(48, 160)))
        return base64.b64encode(raw).decode()
    if name == "keyid":                       # AWS-style access key id shape
        return "AKIA" + "".join(rng.choice(ALNUM_UPPER) for _ in range(16))
    if name == "hftok":                       # platform token shape
        return "hf_" + _hex(rng, 34)
    if name == "tskey":
        return "tskey-auth-" + _hex(rng, 20) + "-" + _hex(rng, 20)
    if name == "ip10":
        return f"10.{rng.randint(0, 40)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if name in ("ip203", "ip198"):            # TEST-NET blocks, never real
        return ("203.0.113." if name == "ip203" else "198.51.100.") + str(
            rng.randint(1, 254))
    if name == "sha":
        return _hex(rng, 40)
    if name == "b32":
        return "".join(rng.choice(ALNUM_UPPER) for _ in range(40))
    raise ContentError(f"unknown placeholder {{{name}}}")


def fill(text: str, rng: random.Random, static: dict) -> str:
    return TOKEN.sub(
        lambda m: _token(m.group(1), m.group(2), rng, static), text)


# --------------------------------------------------------------------- rendering
_SITE_USER = {"sandbox": "root", "worker": "worker", "node": "root",
              "external": "root"}
_SITE_HOST = {"sandbox": "sbx-{hex8}", "worker": "worker-{hex6}",
              "node": "ip-10-0-{n:0,40}-{n:1,254}"}
_SHELL_HEADS = ("sudo", "sh", "bash", "exec", "nohup", "timeout")


def image_for(command_line: str) -> str:
    """Best-effort executable for a command line: the first token, unless
    the line is shell syntax (pipes, redirects, env assignments)."""
    in_single = in_double = False
    for ch in command_line:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double and ch in ";|&><`":
            return "/bin/bash"
    words = command_line.split()
    first = words[0] if words else ""
    assignment = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
    if first.startswith("$") or assignment.match(first) or first in _SHELL_HEADS:
        return "/bin/bash"
    if first == "env" and any(assignment.match(w) for w in words[1:]):
        return "/bin/bash"
    if "/" in first:
        return first
    return f"/usr/bin/{first}"


def _value(value, behavior: dict, rng: random.Random, content: Content):
    if isinstance(value, dict) and set(value) == {"list"}:
        return [_value(v, behavior, rng, content) for v in value["list"]]
    if isinstance(value, list):
        return _value(rng.choice(value), behavior, rng, content)
    if isinstance(value, str):
        if value == "$quote":
            value = content.quote_text(behavior)
        elif value == "$quote_head":
            value = content.quote_text(behavior).split(" #")[0]
        elif value == "$quote_tail":
            sep = behavior.get("tail_sep", "=")
            value = content.quote_text(behavior).split(sep, 1)[1]
        elif value.startswith("$pool:"):
            pool = value[6:]
            if pool not in content.pools:
                raise ContentError(f"unknown pool {pool}")
            value = rng.choice(content.pools[pool])
        return fill(value, rng, content.static)
    return value


def render(behavior: dict, rng: random.Random, content: Content) -> dict:
    """Render one event body (telemetry fields only - never a label)."""
    preset = content.presets.get(behavior.get("preset") or "")
    if behavior.get("preset") and preset is None:
        raise ContentError(f"unknown preset {behavior['preset']}")
    fields = {**(preset or {}), **(behavior.get("fields") or {})}
    body = {key: _value(value, behavior, rng, content)
            for key, value in fields.items()}
    site = behavior.get("site", "")
    if behavior.get("exec"):
        body.setdefault("Image", image_for(body.get("CommandLine", "")))
        body.setdefault("User", _SITE_USER.get(site, "root"))
        body.setdefault("CurrentDirectory", "/root" if body["User"] == "root"
                        else "/home/worker")
        pool = content.pools.get(f"parent:{behavior.get('parent_pool') or site}")
        body.setdefault("ParentImage", rng.choice(pool) if pool else "/bin/bash")
    host = _SITE_HOST.get(site)
    if host and "host.name" not in body:
        body["host.name"] = fill(host, rng, content.static)
    return body


def choose_weighted(behaviors: list[dict], rng: random.Random) -> dict:
    """Pick a behavior from a list by its integer `weight`."""
    weights = [int(b.get("weight", 1)) for b in behaviors]
    return rng.choices(behaviors, weights=weights, k=1)[0]


def field_names(content: Content) -> set[str]:
    """Every body field name the pack can produce (for leak checks)."""
    names: set[str] = set()
    for behavior in content.attack + content.benign["behaviors"]:
        preset = content.presets.get(behavior.get("preset") or "") or {}
        names.update(preset)
        names.update(behavior.get("fields") or {})
        if behavior.get("exec"):
            names.update({"Image", "User", "CurrentDirectory", "ParentImage"})
        if behavior.get("site") in _SITE_HOST:
            names.add("host.name")
    return names
