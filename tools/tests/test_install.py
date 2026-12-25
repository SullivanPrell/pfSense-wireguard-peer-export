"""The package must register its maintenance job, and survive its own upgrade."""

import json
import unittest

from wgxtest import HOOKS, PhpTest, config
import build

JOB = "/usr/local/bin/php -q /usr/local/pkg/wgx_expire.php"


class Install(PhpTest):
    def test_manifest_runs_the_hooks(self):
        compact, full = map(json.loads, build.build_manifests(build.collect()))
        self.assertEqual(set(full["scripts"]),
                         {"post-install", "pre-deinstall", "post-deinstall"})
        self.assertNotIn("scripts", compact)

    def test_install_registers_the_job(self):
        r = self.run_php(HOOKS, config(), call=["wgx_install"])
        self.assertIn([JOB, True], r.cron)

    def test_deinstall_cleans_up_but_upgrade_does_not(self):
        r = self.run_php(HOOKS, config(), call=["wgx_deinstall"])
        self.assertIn([JOB, False], r.cron)
        self.assertEqual(r.cfg["aliases"]["alias"], [])

        r = self.run_php(HOOKS, config(), env={"PKG_UPGRADE": "true"},
                         call=["wgx_deinstall"])
        self.assertEqual((r.cron, r.writes), ([], []))


if __name__ == "__main__":
    unittest.main()
