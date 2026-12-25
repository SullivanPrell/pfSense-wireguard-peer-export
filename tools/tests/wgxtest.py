"""Shared fixture and runner for the tests that execute the package's PHP."""

import copy
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

EXPORT = "usr/local/www/wgx/vpn_wg_export.php"
CRON = "usr/local/pkg/wgx_expire.php"
HOOKS = "usr/local/pkg/wgexport.inc"


def key(c: str) -> str:
    """A well-formed, obviously fake WireGuard key."""
    return c * 42 + "0="


def peer(name: str, ip: str = "10.6.0.10", mask: str = "32", **extra) -> dict:
    return {"enabled": "yes", "tun": "tun_wg0", "descr": name,
            "publickey": key(name[0]),
            "allowedips": {"row": [{"address": ip, "mask": mask}]}, **extra}


def config(*peers: dict, **settings) -> dict:
    return copy.deepcopy({
        "system": {"user": [{"name": "admin"}]},
        "interfaces": {
            "wan": {"if": "em0", "ipaddr": "dhcp", "enable": ""},
            "lan": {"if": "em1", "ipaddr": "192.168.1.1", "subnet": "24", "enable": ""},
            "opt1": {"if": "tun_wg0", "ipaddr": "10.6.0.1", "subnet": "24", "enable": ""},
        },
        "aliases": {"alias": [{"name": "WGX_THROTTLED", "address": ""}]},
        "filter": {"rule": []},
        "installedpackages": {
            "wireguard": {
                "tunnels": {"item": [
                    {"name": "tun_wg0", "enabled": "yes", "listenport": "51820",
                     "publickey": key("S"),
                     "addresses": {"row": [{"address": "10.6.0.1", "mask": "24"}]}},
                    {"name": "tun_wg1", "enabled": "yes", "listenport": "51821",
                     "publickey": key("T"),
                     "addresses": {"row": [{"address": "10.7.0.1", "mask": "24"}]}},
                ]},
                "peers": {"item": list(peers)},
            },
            "wgexport": {"config": [settings]},
        },
    })


class Result:
    def __init__(self, raw: dict):
        self.__dict__.update(raw)

    @property
    def peers(self) -> dict:
        items = self.cfg["installedpackages"]["wireguard"]["peers"]["item"]
        return {p["descr"]: p for p in items}

    @property
    def rules(self) -> list:
        return self.cfg["filter"]["rule"]

    @property
    def json(self) -> dict:
        return json.loads(self.output)


@unittest.skipUnless(shutil.which("php"), "php not installed")
class PhpTest(unittest.TestCase):
    def run_php(self, file: str, cfg: dict, env: dict | None = None, **request) -> Result:
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run(
                ["php", str(Path(__file__).with_name("exec.php"))],
                input=json.dumps({"file": file, "cfg": cfg, **request}).encode(),
                capture_output=True,
                # COPYFILE_DISABLE: macOS tar would add ._ files that FreeBSD's does not.
                env={**os.environ, "COPYFILE_DISABLE": "1", "WGX_TEST_DIR": tmp, **(env or {})},
            )
            result = Path(tmp, "result.json")
            self.assertTrue(result.is_file(), p.stderr)
            r = Result(json.loads(result.read_text()))
        r.sent = p.stdout  # what the handler flushed itself
        self.assertIsNone(r.error, r.error)
        return r
