"""vpn_wg_export.php request handlers."""

import io
import re
import tarfile
import tempfile
import unittest
from html.parser import HTMLParser

import build
from wgxtest import EXPORT, HOOKS, PhpTest, config, key, peer


class Export(PhpTest):
    def post(self, cfg: dict, action: str, files: dict | None = None, **fields):
        return self.run_php(EXPORT, cfg, post={"action": action, **fields}, files=files or {})

    def add(self, cfg: dict | None = None, **fields):
        cfg = cfg or config()
        cfg["filter"]["rule"] = cfg["filter"]["rule"] or [{"descr": "allow all", "type": "pass"}]
        return self.post(cfg, "add_peer", **{
            "tun": "tun_wg0", "publickey": key("n"), "descr": "new",
            "assignedip": "10.6.0.20/32", **fields})

    def test_tier_rules_hold_the_subnet_where_pfsense_reads_it(self):
        r = self.add(tier="internet_only", assignedip="10.6.0.20/32, fd00:6::20/128")
        self.assertTrue(r.json["success"], r.output)
        self.assertIn("IP=10.6.0.20/32, fd00:6::20/128 tier=internet_only", r.audit)
        *tier, last = r.rules
        self.assertEqual(last["descr"], "allow all")
        self.assertEqual({x["type"] for x in tier}, {"block"})
        got = [(x["ipprotocol"], x["source"]["address"], *x["destination"].items()) for x in tier]
        v4, v6 = ("inet", "10.6.0.20"), ("inet6", "fd00:6::20")
        self.assertEqual(got, [
            (*v4, ("address", "192.168.0.0/16")), (*v4, ("address", "172.16.0.0/12")),
            (*v4, ("address", "10.0.0.0/8")), (*v4, ("network", "lan")), (*v4, ("network", "opt1")),
            (*v6, ("address", "fc00::/7")), (*v6, ("network", "lan")), (*v6, ("network", "opt1")),
        ])

    def test_vendor_gets_its_target_and_nothing_else(self):
        for target in ("192.168.1.50", "192.168.1.0/28", "WGX_THROTTLED"):
            r = self.add(tier="vendor", target=target)
            self.assertEqual([(x["type"], x.get("destination")) for x in r.rules[:2]],
                             [("pass", {"address": target}), ("block", {"any": True})])
        # An IPv4 target cannot appear in an inet6 rule.
        r = self.add(tier="vendor", target="192.168.1.50", assignedip="fd00:6::20/128")
        self.assertEqual([x["type"] for x in r.rules], ["block", "pass"])

    def test_unenforceable_tier_is_refused(self):
        for bad in ({"tier": "vendor"}, {"tier": "vendor", "target": "no-such-alias"},
                    {"tier": "guest"}, {"tier": "internet_only", "tun": "tun_wg1"}):
            with self.subTest(bad):
                r = self.add(**bad)
                self.assertFalse(r.json["success"])
                self.assertEqual((r.peers, r.writes, r.wg), ({}, [], []))
        self.assertTrue(self.add(tun="tun_wg1").json["success"])

    def test_ha_allow_rule_takes_a_subnet(self):
        old = {"type": "pass", "interface": "wan", "source": {"network": "203.0.113.0/24"},
               "destination": {"network": "(self)", "port": "443"},
               "descr": "WGX: HA Sync inbound from 203.0.113.0/24"}
        cfg = config()
        cfg["filter"]["rule"] = [old]
        for _ in range(2):  # repairs the old rule, then has nothing to do
            r = self.post(cfg, "ha_bootstrap_allow", primary_ip="203.0.113.0/24", port="443")
            self.assertEqual([x["source"] for x in r.rules], [{"address": "203.0.113.0/24"}])
            cfg = r.cfg
        self.assertEqual(r.writes, [])

    def test_tier_rules_go_with_their_peer(self):
        def rule(ip, iface="opt1"):
            return {"descr": "Zero-Trust [Vendor]: Default Deny", "interface": iface,
                    "source": {"address": ip}}
        keep = [rule("10.6.0.12"), rule("10.6.0.10", "opt9"), {"descr": "mine", "interface": "opt1",
                "source": {"address": "10.6.0.10"}}]
        cfg = config(peer("a", "10.6.0.10"), peer("b", "10.6.0.11"), peer("c", "10.6.0.12"))
        cfg["filter"]["rule"] = [rule("10.6.0.10"), *keep]
        r = self.post(cfg, "delete_peer", idx="0")
        self.assertEqual((list(r.peers), r.rules), (["b", "c"], keep))
        self.assertIn(["filter_configure"], r.calls)

        cfg["filter"]["rule"] = [rule("10.6.0.10"), rule("10.6.0.11/24"), *keep]
        r = self.post(cfg, "bulk_action", sub_action="delete", indices="0,1")
        self.assertEqual((list(r.peers), r.rules), (["c"], keep))

        # Reusing the address of a peer deleted in the native GUI.
        cfg = config()
        cfg["filter"]["rule"] = [rule("10.6.0.20"), *keep]
        self.assertEqual(self.add(cfg, tier="admin").rules, keep)

    def test_deleting_a_tunnel_removes_its_nat_rules(self):
        cfg = config()
        cfg["installedpackages"]["wireguard"]["tunnels"]["item"][1]["descr"] = "Branch"
        keep = [{"descr": "WGX Auto-NAT for tun_wg10"}, {"descr": "WGX Auto-NAT for tun_wg0"},
                {"descr": "my own rule"}]
        cfg["nat"] = {"outbound": {"rule": [{"descr": "WGX Auto-NAT for tun_wg1"}, *keep,
                      {"descr": "WG Auto Setup: Outbound NAT for Branch"}]}}
        r = self.post(cfg, "delete_tunnel", tun_name="tun_wg1", confirm_name="tun_wg1")
        self.assertTrue(r.json["success"], r.output)
        self.assertEqual(r.cfg["nat"]["outbound"]["rule"], keep)

    def test_schedules_from_the_form_are_saved(self):
        page = (build.SRC / EXPORT).read_text()
        select = page[page.index('<select id="peerSchedule"'):]
        options = re.findall(r'<option value="(\w+)"', select[:select.index("</select>")])
        self.assertIn("date_range", options)
        for schedule in options:
            r = self.add(schedule=schedule, sched_date_from="2026-01-01", sched_date_to="2026-02-01")
            self.assertEqual(r.peers["new"]["wgx_schedule"], schedule)
        self.assertEqual(r.peers["new"]["wgx_sched_to"], "2026-02-01")

        for bad in ({"schedule": "sometimes"}, {"schedule": "date_range"},
                    {"schedule": "date_range", "sched_date_to": "2026-02-30"},
                    {"schedule": "date_range", "sched_date_from": "tomorrow"},
                    {"schedule": "date_range", "sched_date_from": "2026-03-01",
                     "sched_date_to": "2026-02-01"}):
            with self.subTest(bad):
                r = self.add(**bad)
                self.assertEqual((r.json["success"], r.peers), (False, {}))

    def test_saving_settings_keeps_the_ones_not_on_the_form(self):
        kept = {"ha_sync": {"enabled": "true", "remote_ip": "192.0.2.2"},
                "quota_limit_gb": "250", "business_hours_start": "7"}
        r = self.post(config(**kept, default_ka="25"), "save_global", default_ka="15")
        saved = r.cfg["installedpackages"]["wgexport"]["config"][0]
        self.assertEqual(saved["default_ka"], "15")
        self.assertEqual({k: saved.get(k) for k in kept}, kept)

    def test_ha_sync_carries_policy_rules_and_spares_the_allow_rule(self):
        tier = {"descr": "Zero-Trust [BYOD]: Block x", "type": "block"}
        quota = {"descr": "WG Suite: Block over-quota peers [WGX_THROTTLED]", "type": "block"}
        primary = config(peer("x"), auto_cron="true")
        primary["filter"]["rule"] = [tier, quota, {"descr": "primary's own"}]
        sent = self.run_php(EXPORT, primary, eval="""return [
            '$GLOBALS["wgx_payload_b64"] = "' . base64_encode(json_encode(wgx_ha_build_payload(wgx_ha_load())))
            . '";' . wgx_ha_remote_apply_code()];""").json[0]

        allow = {"descr": "WGX: HA Sync inbound from 192.0.2.1", "type": "pass"}
        everything = {"descr": "Allow WireGuard Traffic", "type": "pass"}
        backup = config()
        backup["filter"]["rule"] = [allow, everything, {**tier, "descr": "Zero-Trust [BYOD]: old"}]
        r = self.run_php(HOOKS, backup, eval=sent + "return json_decode($toreturn, true);")
        self.assertTrue(r.json["ok"], r.output)
        self.assertEqual(r.rules, [tier, quota, allow, everything])
        self.assertEqual(list(r.peers), ["x"])
        settings = r.cfg["installedpackages"]["wgexport"]["config"][0]
        self.assertEqual(settings["auto_cron"], "false")  # the primary rotates keys, not both
        self.assertIn(["wg_tunnel_sync", ["tun_wg0", "tun_wg1"]], r.calls)

    def test_bulk_export_hands_out_private_keys_once(self):
        cfg = config(peer("a", privatekey=key("P")), peer("b", "10.6.0.11", privatekey=key("Q")),
                     peer("c", "10.6.0.12", privatekey=key("R"), tun="gone"))
        r = self.run_php(EXPORT, cfg, get={"action": "bulk_export", "selected_peers": "0,2"})
        with tarfile.open(fileobj=io.BytesIO(r.sent)) as t:
            self.assertEqual([m.name for m in t if m.isfile()], ["./a_0.conf"])
            self.assertIn(b"PrivateKey = " + key("P").encode(), t.extractfile("./a_0.conf").read())
        self.assertEqual({n: "privatekey" in p for n, p in r.peers.items()},
                         {"a": False, "b": True, "c": True})  # c was not in the archive
        self.assertEqual(len(r.writes), 1)

        # Nothing is purged when the archive could not be built.
        r = self.run_php(EXPORT, cfg, get={"action": "bulk_export"},
                         env={"TMPDIR": "/nonexistent"})
        self.assertIn("error", r.output)
        self.assertEqual((r.writes, "privatekey" in r.peers["a"]), ([], True))

    def test_assigned_ips(self):
        for given, stored in {
            "10.6.0.20": ["10.6.0.20/32"],
            "10.6.0.20/32, fd00:6::20": ["10.6.0.20/32", "fd00:6::20/128"],
            "10.6.0.20 / 24,fd00:6::/64": ["10.6.0.20/24", "fd00:6::/64"],
            "": None, "10.6.0.20/33": None, "10.6.0.20/x": None, "fd00::1/129": None,
            "10.6.0.20, nonsense": None,
        }.items():
            with self.subTest(given):
                r = self.add(assignedip=given)
                self.assertEqual(r.json["success"], stored is not None)
                rows = r.peers["new"]["allowedips"]["row"] if stored else None
                self.assertEqual(rows and [f"{x['address']}/{x['mask']}" for x in rows], stored)

        cfg = config(peer("a", "fd00:7::2", "128"))
        r = self.run_php(EXPORT, cfg, eval="""return
            wgx_allocate_ipv6('tun_wg0', 'fd00:7::1', 64);""")
        self.assertEqual(r.json, "fd00:7::3/128")

    def test_csv_import_follows_the_add_peer_rules(self):
        cfg = config(peer("old", "10.6.0.10"), peer("off", "10.6.0.13", enabled="no"))
        cfg["installedpackages"]["wireguard"]["tunnels"]["item"][0]["wgx_peer_limit"] = "4"
        r = self.post(cfg, "bulk_csv", tun="tun_wg0", csv_data="\r\n".join([
            "Name, IP", "", "Al\x07ice, 10.6.0.11/24", "taken, 10.6.0.10", "twice, 10.6.0.11",
            "v6, fd00:6::2", "third, 10.6.0.12", "over, 10.6.0.14"]))
        self.assertTrue(r.json["success"], r.output)
        self.assertEqual(list(r.peers), ["old", "off", "Alice", "v6", "third"])
        row = {n: p["allowedips"]["row"][0] for n, p in r.peers.items()}
        self.assertEqual((row["Alice"]["mask"], row["v6"]["mask"]), ("32", "128"))
        self.assertEqual(r.peers["v6"]["persistentkeepalive"], "25")
        skipped = r.json["message"].split("Skipped:\n")[1].split("\n")
        self.assertEqual([x.split(":")[0] for x in skipped], ["Name", "taken", "twice", "over"])
        self.assertIn(["wg_tunnel_sync", ["tun_wg0"]], r.calls)

        r = self.post(cfg, "bulk_csv", tun="tun_wg0; id", csv_data="x, 10.6.0.50")
        self.assertEqual((r.json["success"], r.writes, r.wg), (False, [], []))

    def test_restore_takes_back_a_bulk_export(self):
        both = peer("dual", privatekey=key("P"), presharedkey=key("K"))
        both["allowedips"]["row"].append({"address": "fd00:6::10", "mask": "128"})
        cfg = config(both, peer("clash", "10.6.0.11", privatekey=key("Q")))
        archive = self.run_php(EXPORT, cfg, get={"action": "bulk_export"}).sent
        with tempfile.NamedTemporaryFile() as f:
            f.write(archive)
            f.flush()
            r = self.post(config(peer("new", "10.6.0.11")), "restore_tar", tun="tun_wg0",
                          files={"backup_file": {"tmp_name": f.name, "error": 0}})
        self.assertTrue(r.json["success"], r.output)
        self.assertEqual(list(r.peers), ["new", "dual"])
        dual = r.peers["dual"]
        self.assertEqual([f"{x['address']}/{x['mask']}" for x in dual["allowedips"]["row"]],
                         ["10.6.0.10/32", "fd00:6::10/128"])
        self.assertEqual({k: dual[k] for k in ("publickey", "privatekey", "presharedkey")},
                         {k: both[k] for k in ("publickey", "privatekey", "presharedkey")})
        self.assertIn("clash: 10.6.0.11/32 is already assigned", r.json["message"])
        self.assertIn(["wg_tunnel_sync", ["tun_wg0"]], r.calls)

    def test_row_buttons_are_valid_html(self):
        handlers = []
        parser = HTMLParser()
        parser.handle_starttag = lambda tag, attrs: handlers.append(dict(attrs).get("onclick") or "")
        parser.feed(self.run_php(EXPORT, config(peer("O'Neil \"x\"")))
                    .output)
        ping = [h for h in handlers if h.startswith("pingPeer(")]
        self.assertEqual(ping, ['pingPeer("10.6.0.10\\/32", "O\'Neil \\"x\\"", this)'])

    def test_kill_and_disable_override_the_schedule(self):
        off = peer("night", enabled="no", wgx_schedule="nights", wgx_sched_off="1")
        r = self.post(config(off), "kill_peer", tun="tun_wg0", pubkey=key("n"))
        self.assertNotIn("wgx_sched_off", r.peers["night"])
        r = self.post(config(off), "bulk_action", sub_action="disable", indices="0")
        self.assertNotIn("wgx_sched_off", r.peers["night"])


if __name__ == "__main__":
    unittest.main()
