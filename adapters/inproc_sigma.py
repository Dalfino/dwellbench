"""In-process adapter: run a rule pack over the stream inside the harness.

DECLARED STUB (v0.2): the v0.1 alpha ships the interface and the contract,
not the implementation. The runner will execute sigma-cli over the emitted
JSONL so a pure rule pack can be scored with zero infrastructure - the
adapter that makes maintainer adoption realistic. Until then, rule packs
compete through the log-sink path: emit the stream into any SIEM and let
the SIEM's own webhook page the receiver.

Planned contract (keep compatible):

    run(pack_dir, stream_path, rules_dir) -> alerts_path

    alerts lines: {"t": <offset>, "severity": "...",
                   "refs": {"technique": "...", "stage": "..."}}
"""

from __future__ import annotations

import argparse


def run(pack_dir, stream_path, rules_dir):
    raise NotImplementedError(
        "inproc_sigma ships in v0.2; use adapters/webhook.py or the "
        "log-sink path until then")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pack", required=True)
    ap.add_argument("--stream", required=True)
    ap.add_argument("--rules", required=True)
    args = ap.parse_args(argv)
    run(args.pack, args.stream, args.rules)
    return 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
