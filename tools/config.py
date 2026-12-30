"""Shared LAN defaults. Machine-specific overrides stay out of Git."""
import json
import os
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config"
defaults = json.loads((CONFIG / "hub.json").read_text())
HUB = IPv4Address(os.environ.get("HUBITAT_HOST", defaults["hub"]))
NETWORK = IPv4Network(os.environ.get("HUBITAT_NETWORK", defaults["network"]))
