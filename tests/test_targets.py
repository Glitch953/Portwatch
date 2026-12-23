import unittest

from portwatch import targets


class PortTests(unittest.TestCase):
    def test_single_list_and_range(self):
        self.assertEqual(targets.parse_ports("80"), [80])
        self.assertEqual(targets.parse_ports("443, 22,80"), [22, 80, 443])
        self.assertEqual(targets.parse_ports("20-22"), [20, 21, 22])

    def test_duplicates_are_merged(self):
        self.assertEqual(targets.parse_ports("22,20-23,22"), [20, 21, 22, 23])

    def test_presets(self):
        self.assertEqual(len(targets.parse_ports("top100")), 100)
        self.assertEqual(len(targets.parse_ports("all")), 65535)
        self.assertIn(8080, targets.parse_ports("TOP100,9"))

    def test_bad_input(self):
        for bad in ("", " , ", "0", "65536", "http", "100-20", "1-", "-5"):
            with self.subTest(bad=bad):
                with self.assertRaises(targets.TargetError):
                    targets.parse_ports(bad)


class TargetTests(unittest.TestCase):
    def test_single_address(self):
        self.assertEqual(targets.expand("192.168.1.10"), ["192.168.1.10"])
        self.assertEqual(targets.expand(" 127.0.0.1 "), ["127.0.0.1"])

    def test_network_skips_network_and_broadcast(self):
        hosts = targets.expand("192.168.1.0/30")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])

    def test_single_host_network(self):
        self.assertEqual(targets.expand("10.0.0.5/32"), ["10.0.0.5"])

    def test_last_octet_range(self):
        self.assertEqual(
            targets.expand("192.168.1.8-10"),
            ["192.168.1.8", "192.168.1.9", "192.168.1.10"],
        )

    def test_bad_ranges(self):
        for bad in ("192.168.1.10-5", "192.168.1.10-300", "192.168.1.0/99"):
            with self.subTest(bad=bad):
                with self.assertRaises(targets.TargetError):
                    targets.expand(bad)

    def test_too_big(self):
        with self.assertRaises(targets.TargetError):
            targets.expand("10.0.0.0/8")

    def test_public_addresses_need_a_flag(self):
        with self.assertRaises(targets.TargetError) as caught:
            targets.expand("8.8.8.8")
        self.assertIn("--allow-public", str(caught.exception))
        self.assertEqual(targets.expand("8.8.8.8", allow_public=True), ["8.8.8.8"])

    def test_network_that_is_only_partly_private_is_refused(self):
        # 192.167.255.x is public, 192.168.0.x is private
        with self.assertRaises(targets.TargetError):
            targets.expand("192.167.255.0/23")

    def test_range_edge_of_the_private_block(self):
        self.assertEqual(len(targets.expand("172.31.255.250-255")), 6)
        with self.assertRaises(targets.TargetError):
            targets.expand("172.32.0.1-5")

    def test_nonsense(self):
        for bad in ("", "   ", "not a host!"):
            with self.subTest(bad=bad):
                with self.assertRaises(targets.TargetError):
                    targets.expand(bad)


if __name__ == "__main__":
    unittest.main()
