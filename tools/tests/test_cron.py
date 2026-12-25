"""wgx_expire.php: what the five-minute maintenance job does to peers."""

import time
import unittest

from wgxtest import CRON, PhpTest, config, peer

NOW = int(time.time())


class Cron(PhpTest):
    def test_expired_peer_is_disabled_and_dropped_from_the_kernel(self):
        r = self.run_php(CRON, config(peer("temp", expire_time=str(NOW - 60)), peer("staff")))
        self.assertEqual([m[0] for m in r.mail], ["WG Suite: Peer 'temp' has expired"])
        self.assertEqual(r.peers["temp"]["enabled"], "no")
        self.assertEqual(r.peers["staff"]["enabled"], "yes")
        self.assertIn(["wg_tunnel_sync", ["tun_wg0", "tun_wg1"]], r.calls)

    def test_nothing_to_do_writes_nothing(self):
        r = self.run_php(CRON, config(peer("staff")))
        self.assertEqual((r.writes, r.calls), ([], []))

    def test_schedule_only_reenables_peers_it_disabled(self):
        # date_range with no dates is always inside its window; one that ended
        # in 2020 never is.
        on = {"wgx_schedule": "date_range"}
        over = {"wgx_schedule": "date_range", "wgx_sched_to": "2020-01-01"}
        off = {"enabled": "no", "wgx_sched_off": "1"}
        r = self.run_php(CRON, config(
            peer("ended", **over),
            peer("back", **on, **off),
            peer("back-later-expiry", **on, **off, expire_time=str(NOW + 9 * 86400)),
            peer("killed", **on, enabled="no"),
            peer("expired", **on, **off, expire_time=str(NOW - 60)),
            peer("manual", **on, wgx_sched_off="1"),
        ))
        state = {n: (p["enabled"], "wgx_sched_off" in p) for n, p in r.peers.items()}
        self.assertEqual(state, {
            "ended": ("no", True),
            "back": ("yes", False),
            "back-later-expiry": ("yes", False),
            "killed": ("no", False),
            "expired": ("no", True),
            "manual": ("yes", False),
        })

    def test_business_hours_setting_is_used(self):
        # An empty window (0-0) keeps the peer off at any time of day.
        r = self.run_php(CRON, config(peer("office", wgx_schedule="business"),
                                      business_hours_start="0", business_hours_end="0"))
        self.assertEqual(r.peers["office"]["enabled"], "no")
        r = self.run_php(CRON, config(peer("nights", wgx_schedule="nights"),
                                      business_hours_start="0", business_hours_end="24"))
        self.assertEqual(r.peers["nights"]["enabled"], "no")


if __name__ == "__main__":
    unittest.main()
