import asyncio
import unittest

from portwatch import scanner

from .helpers import NGINX, SSH, FakeServers, closed_port


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = FakeServers()
        cls.ssh = cls.fake.add(greeting=SSH)
        cls.web = cls.fake.add(reply=NGINX)
        cls.quiet = cls.fake.add()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def run_scan(self, ports, **options):
        return asyncio.run(scanner.scan(["127.0.0.1"], ports, timeout=1.0, **options))

    def test_finds_open_ports_and_their_services(self):
        found = self.run_scan([self.ssh, self.web, self.quiet, closed_port()])
        by_port = {hit.port: hit for hit in found["127.0.0.1"]}

        self.assertEqual(set(by_port), {self.ssh, self.web, self.quiet})
        self.assertEqual((by_port[self.ssh].service, by_port[self.ssh].detail), ("ssh", "OpenSSH 9.2p1"))
        # this port is not a "web port", so portwatch has to ask before the server talks
        self.assertEqual((by_port[self.web].service, by_port[self.web].detail), ("http", "nginx/1.22.1"))
        self.assertIsNone(by_port[self.quiet].service)

    def test_results_are_sorted_by_port(self):
        found = self.run_scan([self.ssh, self.web, self.quiet])
        ports = [hit.port for hit in found["127.0.0.1"]]
        self.assertEqual(ports, sorted(ports))

    def test_host_without_open_ports_is_left_out(self):
        self.assertEqual(self.run_scan([closed_port()]), {})

    def test_progress_callback(self):
        calls = []
        ports = list(range(40000, 40060))
        self.run_scan(ports, on_progress=lambda done, total: calls.append((done, total)))
        self.assertTrue(calls)
        self.assertEqual(calls[-1][1], 60)

    def test_one_worker_still_gets_through_everything(self):
        found = self.run_scan([self.ssh, self.web], concurrency=1)
        self.assertEqual(len(found["127.0.0.1"]), 2)

    def test_connection_dropped_right_away(self):
        # the quiet server closes the socket on its own after a moment,
        # that should not be reported as an error
        hit = asyncio.run(scanner.probe("127.0.0.1", self.quiet, timeout=1.0, banner_wait=0.8))
        self.assertIsNotNone(hit)


if __name__ == "__main__":
    unittest.main()
