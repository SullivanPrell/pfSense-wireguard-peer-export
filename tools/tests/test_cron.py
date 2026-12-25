"""wgx_expire.php: what the five-minute maintenance job does to peers."""

import time
import unittest

from wgxtest import CRON, PhpTest, config, peer

NOW = int(time.time())


class Cron(PhpTest):
    def test_expired_peer_is_disabled_and_dropped_from_the_kernel(self):
        r = self.run_php(CRON, config(peer("temp", expire_time=str(NOW - 60)), peer("staff")))
        self.assertEqual(r.peers["temp"]["enabled"], "no")
        self.assertEqual(r.peers["staff"]["enabled"], "yes")
        self.assertIn(["wg_tunnel_sync", ["tun_wg0", "tun_wg1"]], r.calls)

    def test_nothing_to_do_writes_nothing(self):
        r = self.run_php(CRON, config(peer("staff")))
        self.assertEqual((r.writes, r.calls), ([], []))


if __name__ == "__main__":
    unittest.main()
