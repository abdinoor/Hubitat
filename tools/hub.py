"""Shared Hubitat JSON transport and device inventory helpers."""
import json
from urllib.request import Request, urlopen

KASA = "Kasa LAN Device"
KLAP = "Tapo KLAP LAN Device"
TPAP = "Tapo TPAP LAN Device"
TUYA = "Tuya LAN Device"
HOST = {KASA: "manualIp", KLAP: "manualIp", TPAP: "deviceIp", TUYA: "host"}


def flatten(nodes):
    for node in nodes:
        yield node["data"]
        yield from flatten(node.get("children") or [])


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
