import os
import tempfile
import unittest

from portwatch.scanner import OpenPort
from portwatch.store import Store, compare


def found(*items):
    """found(("10.0.0.5", 22, "ssh", "OpenSSH 9.2"), ...) -> what scanner.scan returns"""
    result = {}
    for host, port, service, detail in items:
        result.setdefault(host, []).append(OpenPort(port, service, detail))
    return result


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "nested", "scans.db"))

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_save_and_load(self):
        scan_id = self.store.save("10.0.0.5", "top100", 1, found(("10.0.0.5", 22, "ssh", "OpenSSH 9.2")))
        entries = self.store.entries(scan_id)
        self.assertEqual(list(entries), [("10.0.0.5", 22)])
        self.assertEqual(entries[("10.0.0.5", 22)].detail, "OpenSSH 9.2")

    def test_unknown_service_is_stored_as_empty_text(self):
        scan_id = self.store.save("10.0.0.5", "all", 1, found(("10.0.0.5", 4000, None, "")))
        self.assertEqual(self.store.entries(scan_id)[("10.0.0.5", 4000)].service, "")

    def test_latest_matches_target_and_ports(self):
        first = self.store.save("10.0.0.5", "top100", 1, {})
        self.store.save("10.0.0.5", "1-1024", 1, {})
        self.store.save("10.0.0.9", "top100", 1, {})
        self.assertEqual(self.store.latest("10.0.0.5", "top100").id, first)
        self.assertIsNone(self.store.latest("10.0.0.77"))

    def test_latest_before(self):
        first = self.store.save("10.0.0.5", "top100", 1, {})
        second = self.store.save("10.0.0.5", "top100", 1, {})
        self.assertEqual(self.store.latest("10.0.0.5").id, second)
        self.assertEqual(self.store.latest("10.0.0.5", before=second).id, first)
        self.assertIsNone(self.store.latest("10.0.0.5", before=first))

    def test_history_is_newest_first_with_counts(self):
        self.store.save("a", "top100", 1, found(("10.0.0.1", 22, "ssh", ""), ("10.0.0.1", 80, "http", "")))
        self.store.save("b", "top100", 1, {})
        history = self.store.history()
        self.assertEqual([scan.target for scan in history], ["b", "a"])
        self.assertEqual([scan.open_count for scan in history], [0, 2])

    def test_data_survives_reopening(self):
        path = os.path.join(self.tmp.name, "again.db")
        first = Store(path)
        first.save("10.0.0.5", "top100", 1, {})
        first.close()
        second = Store(path)
        self.assertEqual(len(second.history()), 1)
        second.close()


class CompareTests(unittest.TestCase):
    def entries(self, *items):
        store = Store(":memory:")
        return store.entries(store.save("t", "p", 1, found(*items)))

    def test_nothing_changed(self):
        same = [("10.0.0.5", 22, "ssh", "OpenSSH 9.2")]
        self.assertFalse(compare(self.entries(*same), self.entries(*same)))

    def test_opened_closed_and_changed(self):
        old = self.entries(
            ("10.0.0.5", 21, "ftp", "vsFTPd"),
            ("10.0.0.5", 22, "ssh", "OpenSSH 8.4"),
            ("10.0.0.5", 80, "http", "nginx"),
        )
        new = self.entries(
            ("10.0.0.5", 22, "ssh", "OpenSSH 9.2"),
            ("10.0.0.5", 80, "http", "nginx"),
            ("10.0.0.5", 3306, "mysql", ""),
        )
        changes = compare(old, new)
        self.assertEqual([e.port for e in changes.opened], [3306])
        self.assertEqual([e.port for e in changes.closed], [21])
        self.assertEqual(len(changes.changed), 1)
        before, after = changes.changed[0]
        self.assertEqual((before.detail, after.detail), ("OpenSSH 8.4", "OpenSSH 9.2"))

    def test_sorted_by_address_not_alphabetically(self):
        new = self.entries(("10.0.0.10", 22, "ssh", ""), ("10.0.0.9", 22, "ssh", ""))
        changes = compare({}, new)
        self.assertEqual([e.host for e in changes.opened], ["10.0.0.9", "10.0.0.10"])


if __name__ == "__main__":
    unittest.main()
