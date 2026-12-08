"""``sekro keys generate PATH`` / ``sekro keys export-public PATH --business-id biz_…``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

from ._version import __version__
from .errors import MessagingKeyFileError
from .keys import MessagingKey, generate


def _business_id(value: str | None) -> str | None:
    return value or os.environ.get("SEKRO_BUSINESS_ID") or None


def _cmd_generate(args: argparse.Namespace) -> int:
    try:
        key = generate(args.path)
    except FileExistsError:
        print(f"error: {args.path} already exists; not overwriting it", file=sys.stderr)
        return 1
    print(f"Wrote {args.path} (mode 0600). Keep it secret: never commit it or log it.", file=sys.stderr)
    print(f"key agreement key id: {key.ka_key_id}", file=sys.stderr)
    print(f"signing key id:       {key.sig_key_id}", file=sys.stderr)
    business_id = _business_id(args.business_id)
    if business_id:
        print(json.dumps(key.public_bundle(business_id), indent=2))
    else:
        print(
            "Next: sekro keys export-public PATH --business-id biz_… prints the public key to register.",
            file=sys.stderr,
        )
    return 0


def _cmd_export_public(args: argparse.Namespace) -> int:
    business_id = _business_id(args.business_id)
    if not business_id:
        print("error: --business-id (or SEKRO_BUSINESS_ID) is required: the proof binds the key to it", file=sys.stderr)
        return 2
    try:
        key = MessagingKey.from_file(args.path)
        bundle = key.public_bundle(business_id)
    except (OSError, MessagingKeyFileError, ValueError) as exc:
        print(f"error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(bundle, indent=2))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sekro", description="Sekro Business SDK tools.")
    parser.add_argument("--version", action="version", version=f"sekro {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    keys = commands.add_parser("keys", help="messaging keys")
    actions = keys.add_subparsers(dest="action", required=True)
    gen = actions.add_parser("generate", help="generate a messaging key file (mode 0600, never overwritten)")
    gen.add_argument("path")
    gen.add_argument("--business-id", help="also print the public key JSON for this business (biz_…)")
    gen.set_defaults(func=_cmd_generate)
    exp = actions.add_parser(
        "export-public", help="print the public key JSON ({ka_public_key, sig_public_key, proof}) to register"
    )
    exp.add_argument("path")
    exp.add_argument("--business-id", help="your business id (biz_…); default: $SEKRO_BUSINESS_ID")
    exp.set_defaults(func=_cmd_export_public)
    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
