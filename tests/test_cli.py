import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from portwatch import cli

from .helpers import NGINX, SSH, FakeServers, closed_port


def run(*argv):
    """Run the CLI, returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exit_:  # argparse errors
            code = exit_.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeServers()
        self.ssh = self.fake.add(greeting=SSH)
        self.web = self.fake.add(reply=NGINX)
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "scans.db")
        self.ports = f"{self.ssh},{self.web}"

    def tearDown(self):
        self.fake.close()
        self.tmp.cleanup()

    def scan(self, *extra):
        return run("scan", "127.0.0.1", "-p", self.ports, "--db", self.db, "--color", "never", *extra)

    def test_scan_shows_what_is_open(self):
        code, out, _ = self.scan()
        self.assertEqual(code, 0)
        self.assertIn("OpenSSH 9.2p1", out)
        self.assertIn("nginx/1.22.1", out)
        self.assertIn("2 ports", out)
        self.assertIn("First scan of this target", out)
        self.assertNotIn("\033[", out)

    def test_second_scan_reports_no_changes(self):
        self.scan()
        _, out, _ = self.scan()
        self.assertIn("No changes since", out)

    def test_second_scan_reports_a_closed_port(self):
        self.scan()
        self.fake.stop_listening(0)
        code, out, _ = self.scan("--fail-on-change")
        self.assertEqual(code, 1)
        self.assertIn(f"- 127.0.0.1:{self.ssh}/tcp", out)

    def test_json(self):
        code, out, _ = self.scan("--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["hosts_scanned"], 1)
        self.assertEqual({item["port"] for item in data["open"]}, {self.ssh, self.web})
        self.assertIsNone(data["changes"])

    def test_no_save(self):
        self.scan("--no-save")
        self.assertFalse(os.path.exists(self.db))

    def test_diff_needs_two_scans(self):
        self.assertEqual(run("diff", "--db", self.db)[0], 2)  # nothing saved
        self.scan()
        code, _, err = run("diff", "--db", self.db)
        self.assertEqual(code, 2)
        self.assertIn("scan again", err)

    def test_diff_without_changes(self):
        self.scan()
        self.scan()
        code, out, _ = run("diff", "127.0.0.1", "--db", self.db, "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("No changes", out)

    def test_diff_after_a_change(self):
        self.scan()
        self.fake.stop_listening(1)
        self.scan()
        # no target: it should pick the one scanned last
        code, out, _ = run("diff", "--db", self.db, "--color", "never")
        self.assertEqual(code, 1)
        self.assertIn(f"- 127.0.0.1:{self.web}/tcp", out)
        self.assertIn("http", out)

        code, out, _ = run("diff", "--db", self.db, "--json")
        self.assertEqual(json.loads(out)["closed"][0]["port"], self.web)

    def test_history(self):
        self.assertIn("No saved scans", run("history", "--db", self.db)[1])
        self.scan()
        _, out, _ = run("history", "--db", self.db, "--color", "never")
        self.assertIn("127.0.0.1", out)
        self.assertIn("2 open", out)

    def test_public_address_is_refused(self):
        code, _, err = run("scan", "8.8.8.8", "-p", "53", "--db", self.db)
        self.assertEqual(code, 2)
        self.assertIn("--allow-public", err)

    def test_bad_arguments(self):
        self.assertEqual(run("scan", "127.0.0.1", "-p", "http", "--db", self.db)[0], 2)
        self.assertEqual(run("scan", "127.0.0.1", "-t", "0", "--db", self.db)[0], 2)
        self.assertEqual(run("scan", "300.1.1.1", "--db", self.db)[0], 2)
        self.assertEqual(run()[0], 2)

    def test_no_target_and_no_terminal(self):
        with mock.patch("sys.stdin.isatty", return_value=False):
            code, _, err = run("scan", "--db", self.db)
        self.assertEqual(code, 2)
        self.assertIn("no target", err)

    def test_closed_port_scan_finds_nothing(self):
        code, out, _ = run("scan", "127.0.0.1", "-p", str(closed_port()), "--db", self.db, "--color", "never")
        self.assertEqual(code, 0)
        self.assertIn("Nothing is listening", out)


class ChooseTargetTests(unittest.TestCase):
    def pick(self, answer):
        with mock.patch("portwatch.targets.local_ips", return_value=["192.168.1.23"]):
            return cli.choose_target(ask=lambda _: answer, out=io.StringIO())

    def test_pick_by_number(self):
        self.assertEqual(self.pick("1"), "192.168.1.23")
        self.assertEqual(self.pick("2"), "192.168.1.0/24")
        self.assertEqual(self.pick("3"), "127.0.0.1")

    def test_type_your_own(self):
        self.assertEqual(self.pick("10.0.0.50-60"), "10.0.0.50-60")

    def test_number_out_of_the_list_is_taken_as_text(self):
        self.assertEqual(self.pick("9"), "9")

    def test_same_network_is_listed_once(self):
        out = io.StringIO()
        with mock.patch("portwatch.targets.local_ips", return_value=["192.168.1.23", "192.168.1.40"]):
            cli.choose_target(ask=lambda _: "1", out=out)
        self.assertEqual(out.getvalue().count("192.168.1.0/24"), 1)

    def test_menu_is_printed(self):
        out = io.StringIO()
        with mock.patch("portwatch.targets.local_ips", return_value=["192.168.1.23"]):
            cli.choose_target(ask=lambda _: "1", out=out)
        text = out.getvalue()
        self.assertIn("192.168.1.0/24", text)
        self.assertIn("localhost", text)


if __name__ == "__main__":
    unittest.main()
