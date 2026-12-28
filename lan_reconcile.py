"""Compare LAN announcements with Hubitat. Preview by default, never switch loads."""
import argparse
import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
from urllib.request import Request, urlopen

KASA = "Kasa LAN Device"
KLAP = "Tapo KLAP LAN Device"
TPAP = "Tapo TPAP LAN Device"
TUYA = "Tuya LAN Device"
HOST = {KASA: "manualIp", KLAP: "manualIp", TPAP: "deviceIp", TUYA: "host"}


def mac(value):
    value = str(value or "").replace("-", "").replace(":", "").upper()
    return value if re.fullmatch("[0-9A-F]{12}", value) and value != "0"*12 else ""


def flatten(nodes):
    for node in nodes:
        yield node["data"]
        yield from flatten(node.get("children") or [])


@dataclass(frozen=True)
class Seen:
    family: str
    identity: str = field(repr=False)
    ip: str
    model: str
    outlet: str = ""
    device_id: str = field(default="", repr=False)

    @property
    def key(self):
        return self.family, self.identity, self.outlet


async def tplink(target):
    from kasa import Discover
    found = set()

    def collect(packet):
        response = packet["discovery_response"]
        info = response.get("system", {}).get("get_sysinfo") or response.get("result", {})
        identity = mac(info.get("mac") or info.get("mic_mac"))
        if not identity:
            return
        for child in info.get("children") or [{}]:
            found.add(Seen("TP", identity, packet["meta"]["ip"],
                           info.get("model") or info.get("device_model", ""),
                           child.get("id", "")[-2:], info.get("deviceId", "")))

    devices = await Discover.discover(target=target, discovery_timeout=6,
                                      discovery_packets=4, on_discovered_raw=collect)
    for device in devices.values():
        await device.disconnect()
    return found


def tuya_scan():
    import tinytuya
    packets = tinytuya.deviceScan(verbose=False, maxretry=12, poll=False, forcescan=False)
    return {Seen("Tuya", p.get("gwId") or p.get("id"), ip, str(p.get("version")))
            for ip, p in packets.items() if p.get("gwId") or p.get("id")}


def cloud_keys(folder):
    import tinytuya
    cfg = json.loads((folder / "tinytuya.json").read_text())
    if cfg.get("apiDeviceID") == "scan":
        cfg["apiDeviceID"] = None
    response = tinytuya.Cloud(**cfg).getdevices(verbose=True)
    if not isinstance(response, dict) or not response.get("success"):
        raise RuntimeError("cloud inventory unavailable")
    return {x["id"]: x.get("local_key") for x in response["result"]}


def valid_status(item, key):
    import tinytuya
    if not key or len(key.encode()) != 16 or item.model != "3.3":
        return False
    unit = tinytuya.Device(item.identity, item.ip, key, version=3.3,
                           connection_timeout=4, connection_retry_limit=1)
    try:
        result = unit.status()
        return isinstance((result.get("dps") or {}).get("1"), bool)
    except Exception:
        return False
    finally:
        unit.close()


class Hub:
    def __init__(self, address):
        self.base = f"http://{address}/"

    def request(self, path, body=None):
        request = Request(self.base + path, data=json.dumps(body).encode() if body else None,
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=25) as response:
            return json.load(response)

    def detail(self, number):
        return self.request(f"device/fullJson/{number}")

    def inventory(self):
        nodes = self.request("hub2/devicesList")["devices"]
        return [self.detail(int(d["id"])) for d in flatten(nodes) if d["type"] in HOST]

    def save(self, row, changes):
        d = row["device"]
        body = {k: d[k] for k in ("defaultCurrentState", "commandRetry", "showOnHome") if k in d}
        prefs = [dict(name=s["name"], type=s["type"], value=changes[s["name"]])
                 for s in row["settings"] if s["name"] in changes]
        allowed = {HOST[d["deviceTypeName"]]}
        if d["deviceTypeName"] == TUYA:
            allowed.add("localKey")
        if not changes or changes.keys() - allowed or len(prefs) != len(changes):
            raise ValueError("invalid preference update")
        result = self.request("device/preference/save", dict(body, deviceId=d["id"], preferences=prefs))
        if isinstance(result, dict) and result.get("success") is False:
            raise RuntimeError("save failed")


def settings(row):
    return {s["name"]: s["value"] for s in row["settings"]}


def configured(row, name):
    return settings(row).get(name) or row["device"]["data"].get(name)


def address(row):
    d = row["device"]
    return settings(row).get(HOST[d["deviceTypeName"]]) or d["data"].get(
        "host" if d["deviceTypeName"] == TUYA else "deviceIP")


def identity(row, bindings):
    d = row["device"]
    if d["deviceTypeName"] == TUYA:
        return "Tuya", configured(row, "gwId"), ""
    suffix = d["data"].get("plugNo") or ""
    dni = d["deviceNetworkId"]
    if suffix and (not re.fullmatch("[0-9]{2}", suffix) or not dni.endswith(suffix)):
        return "TP", "", suffix
    primary = mac(dni[:-len(suffix)] if suffix else dni)
    bound = bindings.get(str(d["id"]), {})
    if bound and bound.get("dni") != dni:
        return "TP", "", suffix
    candidates = {primary, mac(d["data"].get("serialNumber")), mac(bound.get("mac"))} - {""}
    return "TP", candidates.pop() if len(candidates) == 1 else "", suffix


def blocked(row):
    d, state = row["device"], row.get("deviceState") or {}
    if d.get("disabled") not in (False, None, "false"):
        return "disabled"
    if d["deviceTypeName"] == KASA and str(settings(row).get("rebootDev")).lower() != "false":
        return "reboot setting unsafe or unknown"
    if any(state.get(k) for k in ("active", "queue", "handshake", "klapActive", "klapQueue",
                                  "klapHandshake", "tuyaPending", "tuyaQueue", "awaitingStatus",
                                  "authBlocked", "klapAuthBlocked")):
        return "busy or authentication blocked"
    if any(float(state.get(k) or 0) > time.time()*1000 for k in ("retryAfter", "klapRetryAfter")):
        return "authentication cooldown"
    return ""


def snapshot(row):
    d = row["device"]
    return (d["id"], d["deviceTypeId"], d["deviceNetworkId"], d["data"], settings(row))


def apply(hub, row, changes):
    number = row["device"]["id"]
    latest = hub.detail(number)
    if snapshot(row) != snapshot(latest) or blocked(latest):
        return "SKIP changed or busy"
    hub.save(latest, changes)
    for _ in range(5):
        time.sleep(1)
        current = hub.detail(number)
        d = current["device"]
        field = "host" if d["deviceTypeName"] == TUYA else "deviceIP"
        if (all(settings(current).get(k) == v for k, v in changes.items())
                and d["data"].get(field) == address(current)):
            return "SAVED preferences verified"
    return "CHECK save unconfirmed"


def plan(rows, scans, bindings, local, cloud, network):
    by_key, owners, destinations, saved = (defaultdict(list) for _ in range(4))
    for row in rows:
        owners[identity(row, bindings)].append(row)
        saved[address(row)].append(row)
    # KP200 can emit both parent-only and per-outlet packets.
    discovered = set.union(*scans)
    multi = {(i.identity, i.ip) for i in discovered if i.outlet}
    for item in sorted(discovered, key=lambda i: (IPv4Address(i.ip), i.outlet)):
        if not item.outlet and (item.identity, item.ip) in multi:
            continue
        by_key[item.key].append(item)
        destinations[item.ip].append(item)

    for row in rows:
        d = row["device"]
        key = identity(row, bindings)
        old = address(row)
        changes = {}
        error = d["currentStates"].get("commsError", {}).get("stringValue") == "true"
        items = by_key[key]
        if not key[1]:
            yield row, "REVIEW no unique hardware binding", {}
            continue
        if len(owners[key]) != 1 or len({i.ip for i in items}) > 1:
            yield row, "REVIEW duplicate identity", {}
            continue
        if not items:
            yield row, "MISSING from discovery", {}
            continue
        item = items[0]
        ip = IPv4Address(item.ip)
        if ip not in network or ip in (network.network_address, network.broadcast_address):
            yield row, "REVIEW outside LAN", {}
            continue
        if (any(i.key[:2] != key[:2] for i in destinations[item.ip])
                or any(identity(r, bindings)[:2] != key[:2] for r in saved[item.ip])):
            yield row, "REVIEW conflicting address", {}
            continue
        if any(i.device_id and d["data"].get("deviceId") not in (None, "", i.device_id) for i in items):
            yield row, "REVIEW inconsistent device ID", {}
            continue
        if old != item.ip:
            changes[HOST[d["deviceTypeName"]]] = item.ip
        confirmed = all(any(i in scan for i in items) for scan in scans)
        if changes and not confirmed:
            yield row, "REVIEW not confirmed in both passes", {}
            continue
        if item.family == "Tuya":
            current = configured(row, "localKey")
            candidate = cloud.get(item.identity) or local.get(item.identity)
            verify = changes or error or (candidate and candidate != current)
            if verify and not valid_status(item, current):
                if candidate and candidate != current and valid_status(item, candidate):
                    changes["localKey"] = candidate
                else:
                    yield row, "REVIEW Tuya status failed", {}
                    continue
        if changes:
            if not confirmed:
                yield row, "REVIEW not confirmed in both passes", {}
                continue
            reason = blocked(row)
            if reason:
                yield row, "SKIP " + reason, {}
                continue
            description = f"{old} -> {item.ip}" if old != item.ip else item.ip
            if "localKey" in changes:
                description += " replace verified Tuya key"
            yield row, description, changes
        else:
            yield row, "CHECK Hubitat communication error" if error else "OK", {}
    for key, items in by_key.items():
        if key not in owners:
            item = items[0]
            yield None, f"UNMATCHED {item.family} {item.ip} {item.model} outlet {item.outlet or '-'}", {}


def audit(hub, number, message):
    directory = Path.home() / ".config/hubitat"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / f"{hub}-repairs.log"
    with open(path, "a", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        print(time.strftime("%Y-%m-%dT%H:%M:%S%z"), number, message, file=stream)


def main():
    parser = argparse.ArgumentParser(prog="reconcile-devices", description=__doc__, allow_abbrev=False)
    parser.add_argument("--hub", type=IPv4Address, default="192.168.4.63")
    parser.add_argument("--network", type=IPv4Network, default="192.168.4.0/22")
    parser.add_argument("--tuya-dir", type=Path, default=Path.home() / "Developer/tuya")
    parser.add_argument("--apply", action="store_true", help="save confirmed repairs to Hubitat")
    parser.add_argument("--cloud", action="store_true", help="also check Tuya Cloud for current keys")
    parser.add_argument("--all", action="store_true", help="include matching devices")
    args = parser.parse_args()
    if args.hub not in args.network or not args.network.is_private:
        parser.error("select a private LAN containing the hub")
    logging.disable(logging.CRITICAL)
    hub = Hub(args.hub)
    path = Path.home() / ".config/hubitat" / f"{args.hub}-bindings.json"
    bindings = json.loads(path.read_text()) if path.exists() else {}
    path = args.tuya_dir / "devices.json"
    local = {x["id"]: x.get("key") for x in json.loads(path.read_text())} if path.exists() else {}
    cloud = cloud_keys(args.tuya_dir) if args.cloud else {}
    print("APPLY" if args.apply else "PREVIEW (no writes)", args.hub, flush=True)
    scans = []
    for n in range(2):
        print(f"Discovery pass {n+1}/2", flush=True)
        scans.append(asyncio.run(tplink(str(args.network.broadcast_address))) | tuya_scan())
    print("Reading Hubitat inventory", flush=True)
    rows = hub.inventory()
    matches = repairs = issues = 0
    for row, message, changes in plan(rows, scans, bindings, local, cloud, args.network):
        if message == "OK":
            matches += 1
            if not args.all:
                continue
        elif changes:
            result = "WOULD UPDATE"
            if args.apply:
                audit(args.hub, row["device"]["id"], "planned " + message)
                try:
                    result = apply(hub, row, changes)
                except Exception as exc:
                    result = f"CHECK save error ({type(exc).__name__})"
                audit(args.hub, row["device"]["id"], result)
                if not result.startswith("SAVED"):
                    issues += 1
                    print(result, row["device"]["id"], flush=True)
                    continue
            repairs += 1
            message = result + " " + message
        else:
            issues += 1
        d = row["device"] if row else {}
        print(d.get("id", "-"), d.get("label") or d.get("name", ""), message, flush=True)
    print(f"{len(rows)} Hubitat entries, {matches} matched, {repairs} "
          f"{'saved' if args.apply else 'proposed'}, {issues} findings")
    return 1 if issues or (repairs and not args.apply) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"Reconciliation stopped ({type(exc).__name__}). Check LAN, hub and local configuration.",
              file=sys.stderr)
        sys.exit(2)
