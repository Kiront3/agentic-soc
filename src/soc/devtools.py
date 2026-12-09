"""Utilidades de desarrollo: emitir JWT de prueba.

python -m soc.devtools token --sub sup-maria --role soc_approver
"""

from __future__ import annotations

import argparse

from soc.common.auth import issue_dev_jwt
from soc.common.config import get_settings


def main() -> None:
    parser = argparse.ArgumentParser(prog="soc.devtools")
    sub = parser.add_subparsers(dest="cmd", required=True)
    tok = sub.add_parser("token", help="emite un JWT de desarrollo (HS256)")
    tok.add_argument("--sub", required=True)
    tok.add_argument("--role", action="append", default=[])
    tok.add_argument("--ttl", type=int, default=3600)
    args = parser.parse_args()
    print(issue_dev_jwt(get_settings(), args.sub, args.role, args.ttl))


if __name__ == "__main__":
    main()
