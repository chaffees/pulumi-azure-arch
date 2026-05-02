#!/usr/bin/env python3
"""Destroy a stack and immediately purge its soft-deleted Azure resources.

Usage:
    python purge.py [--stack STACK_NAME]

Soft-deleted resources purged after destroy:
  - Key Vault          ({prefix}-kv)          — 7-day Azure minimum
  - App Configuration  ({prefix}-appconfig)   — 1-day Azure minimum
  - Log Analytics WS   ({prefix}-log-workspace) — 14-day Azure platform default

Run this instead of 'pulumi destroy' when you intend to redeploy with the same
prefix immediately afterwards.
"""

import argparse
import os
import subprocess
import sys

from pulumi import automation


def _run(cmd: list[str], description: str) -> None:
    print(f"\n==> {description}")
    result = subprocess.run(cmd, check=False)
    if result.returncode != 0:
        # Non-zero exits are expected for some purge steps (e.g. Log Analytics
        # workspace already gone because the resource group was deleted first).
        print(f"    [warning] command exited with code {result.returncode} — continuing")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--stack",
        default="dev",
        help="Pulumi stack name to destroy (default: dev)",
    )
    args = parser.parse_args()

    work_dir = os.path.dirname(os.path.abspath(__file__))

    print(f"==> Selecting stack '{args.stack}'")
    stack = automation.select_stack(args.stack, work_dir=work_dir)

    # Read config values, falling back to the same defaults used in __main__.py
    def get_cfg(key: str, default: str) -> str:
        try:
            return stack.get_config(f"pulumi-azure-arch:{key}").value
        except Exception:
            return default

    prefix = get_cfg("prefix", "webapp")
    location = get_cfg("location", "eastus")
    rg = f"{prefix}-rg"

    print(f"    prefix   : {prefix}")
    print(f"    location : {location}")
    print(f"    stack    : {args.stack}")

    # Confirm before destroying
    answer = input("\nThis will DESTROY all resources and purge soft-deleted names. Continue? [y/N] ")
    if answer.strip().lower() != "y":
        print("Aborted.")
        sys.exit(0)

    print("\n==> Running pulumi destroy …")
    stack.destroy(on_output=print)

    # Purge soft-deleted resources so the names are immediately reusable
    _run(
        ["az", "keyvault", "purge", "--name", f"{prefix}-kv", "--location", location],
        f"Purging Key Vault '{prefix}-kv'",
    )
    _run(
        [
            "az", "appconfig", "purge",
            "--name", f"{prefix}-appconfig",
            "--location", location,
            "--yes",
        ],
        f"Purging App Configuration '{prefix}-appconfig'",
    )
    _run(
        [
            "az", "monitor", "log-analytics", "workspace", "delete",
            "--resource-group", rg,
            "--workspace-name", f"{prefix}-log-workspace",
            "--force", "true",
            "--yes",
        ],
        f"Force-deleting Log Analytics Workspace '{prefix}-log-workspace' (404 is fine if RG is gone)",
    )

    print("\n==> Done. All soft-deleted resources have been purged.")


if __name__ == "__main__":
    main()
