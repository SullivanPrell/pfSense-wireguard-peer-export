"""--verify must reject any package this tree would not have built."""

import contextlib
import io
import json
import lzma
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import build  # noqa: E402


def repack(edit) -> bytes:
    """Rebuild the package tar with edit(name, info, data) applied; None drops it."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(build.archive())) as src, \
            tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as dst:
        for m in src:
            data = src.extractfile(m).read() if m.isreg() else b""
            data = edit(m, data)
            if data is None:
                continue
            m.size = len(data)
            dst.addfile(m, io.BytesIO(data))
        extra = edit(None, b"")
        if extra:
            dst.addfile(tarfile.TarInfo(extra))
    return out.getvalue()


class Verify(unittest.TestCase):
    def verify(self, raw: bytes) -> int:
        with tempfile.NamedTemporaryFile(suffix=".pkg") as f, \
                contextlib.redirect_stdout(io.StringIO()):
            Path(f.name).write_bytes(lzma.compress(raw))
            return build.cmd_verify(Path(f.name))

    def test_accepts_own_build(self):
        self.assertEqual(self.verify(build.archive()), 0)

    def test_rejects_tampering(self):
        page = "/usr/local/www/wgx/vpn_wg_export.php"

        def payload(m, data):
            # The manifest still declares the original hash.
            return data + b"\n" if m and m.name == page else data

        def script(m, data):
            if m and m.name == "+MANIFEST":
                return json.dumps({**json.loads(data),
                                   "scripts": {"post-install": "id"}}).encode()
            return data

        def mode(m, data):
            if m and m.name == page:
                m.mode = 0o4755
            return data

        def extra(m, data):
            return "/usr/local/etc/rc.d/extra" if m is None else data

        def missing(m, data):
            return None if m and m.name == page else data

        for edit in (payload, script, mode, extra, missing):
            with self.subTest(edit.__name__):
                self.assertEqual(self.verify(repack(edit)), 1)


if __name__ == "__main__":
    unittest.main()
