"""Run with: python3 -m unittest discover -s tests

The live tests start local TLS servers from tests/testserver (needs Go 1.24+,
whose TLS stack supports X25519MLKEM768). They are skipped if Go is missing.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import quantumcheck as q  # noqa: E402


class Unit(unittest.TestCase):
    def test_mlkem_key_is_well_formed(self):
        ek = q.mlkem768_dummy_public_key()
        self.assertEqual(len(ek), 1184)
        poly = ek[:1152]
        for i in range(0, len(poly), 3):
            b0, b1, b2 = poly[i:i + 3]
            self.assertLess(b0 | ((b1 & 0x0F) << 8), 3329)
            self.assertLess((b1 >> 4) | (b2 << 4), 3329)

    def test_client_hello_shape(self):
        ch = q.build_client_hello("example.com", [q.GROUP_X25519MLKEM768, q.GROUP_X25519],
                                  [q.GROUP_X25519MLKEM768, q.GROUP_X25519])
        self.assertEqual(ch[0], 0x16)
        self.assertEqual(struct.unpack("!H", ch[3:5])[0], len(ch) - 5)
        self.assertEqual(ch[5], 1)  # ClientHello
        self.assertIn(b"example.com", ch)
        self.assertIn(struct.pack("!H", 0x11EC), ch)

    def _server_hello(self, version, group, hrr=False):
        rnd = q.HRR_RANDOM if hrr else os.urandom(32)
        ks = struct.pack("!H", group) if hrr else struct.pack("!H", group) + struct.pack(
            "!H", 1120 if group == 0x11EC else 32) + os.urandom(1120 if group == 0x11EC else 32)
        exts = (struct.pack("!HH", 0x002B, 2) + struct.pack("!H", version)
                + struct.pack("!HH", 0x0033, len(ks)) + ks)
        return (struct.pack("!H", 0x0303) + rnd + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
                + struct.pack("!H", len(exts)) + exts)

    def test_parse_pq_server_hello(self):
        r = q.parse_server_hello(self._server_hello(0x0304, 0x11EC))
        self.assertEqual((r["version"], r["group"], r["hrr"]), (0x0304, 0x11EC, False))

    def test_parse_hrr(self):
        r = q.parse_server_hello(self._server_hello(0x0304, 0x11EC, hrr=True))
        self.assertTrue(r["hrr"])

    def test_targets(self):
        t = q.parse_targets(["https://Example.com/x, portal:portal.example.in", "mail:mx.example.com", "not a domain"])
        self.assertEqual(t, [("website", "example.com", 443), ("portal", "portal.example.in", 443),
                             ("mail", "mx.example.com", 25)])
        self.assertEqual(q.parse_targets(["$(rm -rf /)", "a;b.com"]), [])

    def test_overall_grade(self):
        self.assertEqual(q.overall_grade([{"grade": "GREEN"}, {"grade": "AMBER"}]), "AMBER")
        self.assertEqual(q.overall_grade([{"grade": "GREEN"}, {"grade": "UNKNOWN"}]), "GREEN")


@unittest.skipUnless(shutil.which("go"), "Go not installed")
class Live(unittest.TestCase):
    procs = []

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        binary = os.path.join(cls.tmp, "testserver")
        subprocess.run(["go", "build", "-o", binary, "."], cwd=os.path.join(HERE, "testserver"), check=True)
        for port, mode in ((18443, "pq"), (18444, "classic"), (18445, "tls12")):
            cls.procs.append(subprocess.Popen([binary, "-addr", "127.0.0.1:%d" % port, "-mode", mode],
                                              stderr=subprocess.DEVNULL))
        time.sleep(1.5)

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_grades(self):
        g = {p: q.check_endpoint("127.0.0.1", p, "website", 3)["grade"] for p in (18443, 18444, 18445)}
        self.assertEqual(g, {18443: "GREEN", 18444: "AMBER", 18445: "RED"})

    def test_unreachable(self):
        r = q.check_endpoint("127.0.0.1", 18446, "website", 2)
        self.assertEqual(r["grade"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("go"), "Go not installed")
class FullReport(unittest.TestCase):
    """Runs the paid-report checks against a deliberately weak local server."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        binary = os.path.join(cls.tmp, "testserver")
        subprocess.run(["go", "build", "-o", binary, "."], cwd=os.path.join(HERE, "testserver"), check=True)
        env = dict(os.environ, GODEBUG="tls10server=1,tlsrsakex=1")
        cls.ca = os.path.join(cls.tmp, "ca.pem")
        cls.procs = [
            subprocess.Popen([binary, "-addr", "127.0.0.1:18546", "-mode", "weak", "-http", "127.0.0.1:18580",
                              "-cafile", cls.ca], env=env, stderr=subprocess.DEVNULL),
            subprocess.Popen([binary, "-addr", "127.0.0.1:12525", "-mode", "smtp"], stderr=subprocess.DEVNULL)]
        time.sleep(1.5)

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_findings(self):
        import fullreport as fr
        os.environ["SSL_CERT_FILE"] = self.ca
        try:
            ctx = fr.Ctx("sharmadental.example", "127.0.0.1", 18546, 18580, 12525, "mx.sharmadental.example",
                         os.path.join(HERE, "fixtures", "sample_dns.json"), 4.0)
            fr.run(ctx)
        finally:
            os.environ.pop("SSL_CERT_FILE", None)
        keys = {f["key"] for f in ctx.findings}
        for k in ("oldtls", "pq", "ciphers", "certexp", "redirect", "hsts", "headers", "disclosure",
                  "dmarc", "mtasts", "caa", "dnssec", "mailpq"):
            self.assertIn(k, keys)
        self.assertNotIn("certtrust", keys)
        self.assertNotIn("spf", keys)
        self.assertEqual(ctx.facts["tls_versions"], {"TLS 1.3": True, "TLS 1.2": True, "TLS 1.1": True, "TLS 1.0": True})
        self.assertEqual(ctx.facts["cert"]["key_bits"], 2048)
        html = fr.render_html(ctx, "Test Clinic", "REF-1")
        self.assertIn("Prioritised remediation plan", html)


class Orders(unittest.TestCase):
    def test_extract_order(self):
        import orders
        p = {"email": "a@clinic.in", "notes": {"website_address": "https://www.Clinic.in/home", "business_name": "Clinic & Co"}}
        self.assertEqual(orders.extract_order(p), ("clinic.in", "Clinic & Co"))
        self.assertEqual(orders.extract_order({"email": "x@gmail.com", "notes": {}}), (None, ""))
        self.assertEqual(orders.extract_order({"email": "x@lawfirm.co.in", "notes": []}), ("lawfirm.co.in", ""))
        o = {"notes": {"Website": "shop.example.com"}}
        self.assertEqual(orders.extract_order({"email": "x@gmail.com", "notes": {}}, o)[0], "shop.example.com")
