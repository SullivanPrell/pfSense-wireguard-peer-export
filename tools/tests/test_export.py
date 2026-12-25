"""vpn_wg_export.php request handlers."""

import unittest

from wgxtest import EXPORT, PhpTest, config, key, peer


class Export(PhpTest):
    def post(self, cfg: dict, action: str, **fields):
        return self.run_php(EXPORT, cfg, post={"action": action, **fields})

    def test_kill_and_disable_override_the_schedule(self):
        off = peer("night", enabled="no", wgx_schedule="nights", wgx_sched_off="1")
        r = self.post(config(off), "kill_peer", tun="tun_wg0", pubkey=key("n"))
        self.assertNotIn("wgx_sched_off", r.peers["night"])
        r = self.post(config(off), "bulk_action", sub_action="disable", indices="0")
        self.assertNotIn("wgx_sched_off", r.peers["night"])


if __name__ == "__main__":
    unittest.main()
