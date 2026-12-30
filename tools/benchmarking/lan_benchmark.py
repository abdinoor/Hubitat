"""Read-only C-7 LAN runtime and command benchmark. No device commands or scheduling."""
import argparse
from tools.config import HUB
from collections import Counter, defaultdict
from datetime import datetime
from ipaddress import IPv4Address
import json
import math
import re
import statistics
import time

from tools.hub import HOST, KLAP, TPAP, Hub, flatten


def inventory(hub):
    nodes = hub.request("hub2/devicesList")["devices"]
    return {str(d["id"]): d["type"] for d in flatten(nodes) if d["type"] in HOST}


def sample(hub):
    stats = hub.request("logs/json")
    return dict(end=time.time(), queued=len(stats["hubCommands"]), running=len(stats["runningJobs"]),
                devices={str(x["id"]): [x["total"], x["count"], x.get("pendingEventsCount", 0)]
                         for x in stats["deviceStats"]},
                jobs=[(x["link"], x["methodName"], x["nextRunDt"])
                      for x in stats["jobs"] if x.get("nextRunDt")])


def summarize(rows, fleet):
    start, end = rows[0]["end"], rows[-1]["end"]
    elapsed = end - start
    if not fleet or elapsed <= 0:
        raise ValueError("Empty fleet or invalid measurement interval")
    missing = Counter()
    peaks = Counter()
    for row in rows:
        jobs = Counter((link.split("/")[-1], handler) for link, handler, _ in row["jobs"]
                       if link.startswith("/device/edit/"))
        for i, family in fleet.items():
            for handler in ["poll"] + {KLAP: ["renewKlapSession"], TPAP: ["renewSession"]}.get(family, []):
                if jobs[i, handler] != 1:
                    missing[f"{i}/{handler}"] += 1
        peaks["queued"] = max(peaks["queued"], row["queued"])
        peaks["running"] = max(peaks["running"], row["running"])
        peaks["pending"] = max(peaks["pending"], sum(v[2] or 0 for v in row["devices"].values()))
    families = defaultdict(Counter)
    for i, family in fleet.items():
        series = [s["devices"].get(i) for s in rows]
        if any(v is None for v in series):
            raise ValueError(f"Device {i} missing from runtime statistics")
        if any(b[k] < a[k] for a, b in zip(series, series[1:]) for k in (0, 1)):
            raise ValueError(f"Device {i} statistics reset during measurement")
        families[family]["runtime_ms"] += series[-1][0] - series[0][0]
        families[family]["calls"] += series[-1][1] - series[0][1]
    runtime = sum(v["runtime_ms"] for v in families.values())
    return dict(devices=len(fleet), seconds=round(elapsed, 2), samples=len(rows),
                runtime_ms_per_min=round(60 * runtime / elapsed, 2), families=dict(families),
                max_hub_counts=dict(peaks), samples_without_exactly_one_job=dict(missing))


def event_metrics(events):
    # Match at most one changed attribute per command. A newer command supersedes
    # the prior one. An unchanged device may emit no new event at all.
    pending = {}
    counts = Counter()
    latencies = []
    for stamp, device, name, value in sorted(events, key=lambda row: row[0]):
        if name in ("command-on", "command-off", "command-setLevel"):
            counts[name] += 1
            pending[device] = stamp, name, value
        elif name == "commsError" and value == "true":
            counts["error_events"] += 1
            pending.pop(device, None)
        elif device in pending and name in ("level", "switch"):
            issued, command, target = pending[device]
            if stamp - issued > 15000:
                pending.pop(device)
                continue
            if command == "command-setLevel" and target != 0:
                match = name == "level" and target is not None and str(target) == str(value)
            else:
                match = name == "switch" and value == ("on" if command == "command-on" else "off")
            if match:
                latencies.append(stamp - issued)
                pending.pop(device)
    counts["matched"] = len(latencies)
    if latencies:
        latencies.sort()
        counts["median_ms"] = statistics.median(latencies)
        counts["p95_ms"] = latencies[math.ceil(.95 * len(latencies)) - 1]
        counts["max_ms"] = latencies[-1]
    return dict(counts)


def collect(hub, minutes):
    fleet = inventory(hub)
    if not fleet:
        raise ValueError("No supported devices")
    rows = [sample(hub)]
    start = time.monotonic()
    for n in range(1, 4 * minutes + 1):
        time.sleep(max(0, start + 15 * n - time.monotonic()))
        rows.append(sample(hub))
    if inventory(hub) != fleet:
        raise ValueError("Fleet changed during measurement")
    result = summarize(rows, fleet)
    events = defaultdict(list)
    for i, family in fleet.items():
        for e in hub.request(f"device/eventsJson/{i}"):
            t = datetime.fromisoformat(e["date"]).timestamp()
            if rows[0]["end"] <= t < rows[-1]["end"]:
                value = e.get("value")
                if e["name"] == "command-setLevel":
                    m = re.search(r"setLevel\((\d+)", e.get("descriptionText") or "")
                    value = int(m[1]) if m else None
                events[family].append((round(1000*t), i, e["name"], value))
    result["retained_events"] = {f: event_metrics(events[f]) for f in sorted(set(fleet.values()))}
    result["start_epoch"] = rows[0]["end"]
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hub", type=IPv4Address, default=HUB)
    parser.add_argument("--minutes", type=int, default=45)
    args = parser.parse_args()
    if args.minutes < 1:
        parser.error("Choose a positive duration in minutes")
    print(json.dumps(collect(Hub(args.hub), args.minutes), indent=2, sort_keys=True))
