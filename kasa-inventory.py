#!/usr/bin/env python3
"""Read-only python-kasa discovery and Hubitat inventory comparison.

Example: venv/bin/python kasa-inventory.py --hub 192.168.4.63 --target 192.168.7.255
Only uses UDP discovery and the Hubitat devices list. No logins to switches,
device updates, preference writes, or power commands.
"""
import argparse
import asyncio
import csv
from ipaddress import IPv4Address
import json
import sys
from urllib.request import urlopen

from kasa import Discover


def flatten(nodes):
    for node in nodes:
        yield node["data"]
        yield from flatten(node.get("children") or [])


def normalize(mac):
    return mac.replace("-", "").replace(":", "").upper()


async def discover(target):
    found = {}

    def collect(packet):
        response = packet["discovery_response"]
        info = response.get("system", {}).get("get_sysinfo") or response.get("result", {})
        mac = normalize(info.get("mac") or info.get("mic_mac") or "")
        if not mac:
            return
        ip = packet["meta"]["ip"]
        model = info.get("model") or info.get("device_model", "")
        # Dual-protocol devices can also answer without aliases or children.
        if (ip, mac) not in found or info.get("children") or info.get("alias"):
            found[ip, mac] = (model, info.get("alias", ""), info.get("children") or [])

    for address in dict.fromkeys([target, "255.255.255.255"]):
        devices = await Discover.discover(target=address, discovery_timeout=6,
                                          discovery_packets=4, on_discovered_raw=collect)
        for device in devices.values():
            await device.disconnect()
    return found


def compare(found, nodes):
    hub = {}
    for d in flatten(nodes):
        if d["type"].startswith(("Tapo ", "Kasa ")):
            states = {s["key"]: s["value"] for s in d["currentStates"] or []}
            hub[d["id"]] = (d, states)
    seen = set()
    for (ip, mac), (model, name, children) in sorted(found.items(), key=lambda item: IPv4Address(item[0][0])):
        for child in children or [{}]:
            suffix = child.get("id", "")[-2:]
            alias = child.get("alias") or name
            exact = [i for i, (d, _) in hub.items() if normalize(d["dni"]) == mac + suffix]
            by_ip = [i for i, (_, s) in hub.items() if s.get("deviceIP") == ip]
            matches = exact or by_ip
            if len(matches) != 1:
                yield ip, model, alias, "", "", "", "ambiguous" if matches else "unlisted"
                continue
            i = matches[0]
            d, states = hub[i]
            addr = states.get("deviceIP", "")
            note = "hardware" if exact else "IP only"
            if addr != ip:
                note = "address changed"
            elif len(by_ip) > len(children or [{}]) or i in seen:
                note = "check duplicate"
            if states.get("commsError") == "true":
                note += ", communication error"
            seen.add(i)
            yield ip, model, alias, i, d["name"], addr, note
    for i in sorted(hub.keys() - seen):
        d, states = hub[i]
        yield "", "", "", i, d["name"], states.get("deviceIP", ""), "not seen"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hub", required=True, type=IPv4Address)
    parser.add_argument("--target", required=True, type=IPv4Address)
    args = parser.parse_args()
    found = asyncio.run(discover(str(args.target)))
    with urlopen(f"http://{args.hub}/hub2/devicesList", timeout=30) as response:
        nodes = json.load(response)["devices"]
    writer = csv.writer(sys.stdout)
    writer.writerow(["Discovered IP", "Model", "Alias", "ID", "Hubitat", "Saved IP", "Match"])
    writer.writerows(compare(found, nodes))
    print(f"{len(found)} physical devices discovered", file=sys.stderr)


if __name__ == "__main__":
    main()
