"""Inspect deployed Groovy source or update explicitly selected code records."""
import argparse
from datetime import datetime, timezone
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from tools.config import CONFIG, HUB, ROOT
from tools.hub import HOST, Hub, flatten


class DeploymentError(Exception):
    pass


def manifest():
    entries = json.loads((CONFIG / "deployments.json").read_text())
    seen = set()
    for key, entry in entries.items():
        kind, number = entry["kind"], entry["id"]
        path = (ROOT / entry["path"]).resolve()
        if (kind not in ("app", "driver") or type(number) is not int or number <= 0
                or (kind, number) in seen or not path.is_relative_to(ROOT / (kind + "s"))
                or path.name != key + ".groovy"):
            raise DeploymentError(f"Invalid inventory entry for {key}")
        seen.add((kind, number))
    return entries


def source(entry, worktree):
    path = entry["path"]
    if worktree:
        text = (ROOT / path).read_text()
    else:
        text = subprocess.check_output(["git", "show", "HEAD:" + path], cwd=ROOT).decode()
    # The integration apps use a constant for their namespace.
    definition = re.search(r'\bdefinition\s*\(\s*name\s*:\s*["\x27]([^"\x27]+)["\x27],\s*'
                           r'namespace\s*:\s*(?:["\x27]([^"\x27]+)["\x27]|(NAMESPACE)\b)', text)
    if not definition:
        raise DeploymentError(f"Cannot identify {path}")
    name, namespace, constant = definition.groups()
    if constant:
        match = re.search(r'\bString NAMESPACE\s*=\s*"([^"]+)"', text)
        namespace = match and match[1]
    if (name, namespace) != (entry["name"], entry["namespace"]):
        raise DeploymentError(f"Definition mismatch in {path}")
    return text


def live(hub, entry):
    data = hub.request(f"{entry['kind']}/list/single/data/{entry['id']}")
    if len(data) != 1 or any(data[0].get(k) != entry[k] for k in ("name", "namespace", "id")):
        raise DeploymentError(f"Unexpected hub identity for {entry['path']}")
    record = data[0]
    if not record.get("source") or not isinstance(record.get("version"), int):
        raise DeploymentError(f"Incomplete hub record for {entry['path']}")
    return record


def health(hub):
    devices = flatten(hub.request("hub2/devicesList")["devices"])
    total = bad = 0
    for device in devices:
        if device["type"] not in HOST:
            continue
        total += 1
        states = {s["key"]: s["value"] for s in device["currentStates"] or []}
        if str(states.get("commsError")).lower() != "false" or device.get("disabled") is True:
            bad += 1
            print("CHECK", device["id"], device["name"], "disabled" if device.get("disabled")
                  else "communication error or unknown status")
    print(f"LAN devices reporting healthy: {total-bad}/{total}")
    return total > 0 and not bad


def install(hub, changes, backup_dir):
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-"),
                                   dir=backup_dir))
    for key, entry, old, _ in changes:
        path = folder / f"{key}-{entry['id']}-v{old['version']}.groovy"
        path.write_text(old["source"])
        path.chmod(0o600)
    print("Backups:", folder, flush=True)
    for key, entry, old, target in changes:
        current = live(hub, entry)
        if old["version"] != current["version"] or old["source"] != current["source"]:
            raise DeploymentError(f"{key} changed during deployment. Review the hub source.")
        result = hub.request(entry["kind"] + "/saveOrUpdateJson",
                             dict(id=entry["id"], version=old["version"], source=target))
        if not result.get("success"):
            raise DeploymentError(f"Hub rejected {key}. Check the Hubitat code editor.")
        saved = live(hub, entry)
        if saved["source"].strip() != target.strip():
            raise DeploymentError(f"Read-back mismatch for {key}")
        print(f"VERIFIED {key} v{saved['version']}", flush=True)


def main(argv=None):
    entries = manifest()
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    verify = actions.add_parser("verify", description="Compare to Git HEAD and read LAN health.", allow_abbrev=False)
    deploy = actions.add_parser("deploy", description="Preview selected worktree sources.", allow_abbrev=False)
    for cmd in (verify, deploy):
        cmd.add_argument("--hub", type=IPv4Address, default=HUB)
        cmd.add_argument("targets", nargs="+" if cmd is deploy else "*", metavar="TARGET",
                         help=", ".join(entries))
    verify.add_argument("--worktree", action="store_true", help="compare local files instead of HEAD")
    deploy.add_argument("--apply", action="store_true", help="back up, save and verify changed targets")
    args = parser.parse_args(argv)
    targets = list(dict.fromkeys(args.targets or entries))
    if set(targets) - entries.keys():
        parser.error("Unknown target. Choose from " + ", ".join(entries))
    writing = args.action == "deploy"
    hub = Hub(args.hub)
    changes = []
    for key in targets:
        entry = entries[key]
        target = source(entry, writing or args.worktree)
        old = live(hub, entry)
        differs = old["source"].strip() != target.strip()
        if differs:
            changes.append((key, entry, old, target))
        print(f"{'DIFF' if differs else 'OK'} {key} {entry['kind']} {entry['id']} v{old['version']}")
    if not writing:
        healthy = health(hub)
        return int(bool(changes) or not healthy)
    if not args.apply:
        print(f"Preview only. {len(changes)} change(s). Use --apply to save.")
    elif changes:
        install(hub, changes, Path.home() / ".config/hubitat/backups" / str(args.hub))
    else:
        print("Already current.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DeploymentError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Stopped ({type(error).__name__}). Check configuration and hub access, then verify source.")
