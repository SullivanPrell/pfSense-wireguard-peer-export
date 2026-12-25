"""The package must register its maintenance job, and survive its own upgrade."""

import json
import unittest

from wgxtest import HOOKS, PhpTest, config, peer
import build

JOB = "/usr/local/bin/php -q /usr/local/pkg/wgx_expire.php"


class Install(PhpTest):
    def test_manifest_runs_the_hooks(self):
        compact, full = map(json.loads, build.build_manifests(build.collect()))
        self.assertEqual(set(full["scripts"]),
                         {"post-install", "pre-deinstall", "post-deinstall"})
        self.assertNotIn("scripts", compact)

    def test_install_registers_the_job(self):
        r = self.run_php(HOOKS, config(), eval="wgx_install();")
        self.assertIn([JOB, True], r.cron)

    def test_deinstall_cleans_up_but_upgrade_does_not(self):
        r = self.run_php(HOOKS, config(), eval="wgx_deinstall();")
        self.assertIn([JOB, False], r.cron)
        self.assertEqual(r.cfg["aliases"]["alias"], [])

        r = self.run_php(HOOKS, config(), env={"PKG_UPGRADE": "true"},
                         eval="wgx_deinstall();")
        self.assertEqual((r.cron, r.writes), ([], []))

    def test_install_repairs_ignored_tier_rules(self):
        def rule(ip):
            return {"descr": "Zero-Trust [BYOD]: Block x", "source": {"address": ip},
                    "destination": {"network": "10.0.0.0/8"}}
        cfg = config(peer("guest", "10.6.0.10", wgx_tier="internet_only"),
                     peer("admin", "10.6.0.11", wgx_tier="admin"))
        own = {"descr": "mine", "source": {"any": ""}, "destination": {"network": "lan"}}
        cfg["filter"]["rule"] = [rule("10.6.0.10"), rule("10.6.0.11"), own]
        r = self.run_php(HOOKS, cfg, eval="wgx_install();")
        self.assertEqual([x["destination"] for x in r.rules],
                         [{"address": "10.0.0.0/8"}, {"network": "10.0.0.0/8"}, {"network": "lan"}])
        self.assertIn(["filter_configure"], r.calls)


if __name__ == "__main__":
    unittest.main()
