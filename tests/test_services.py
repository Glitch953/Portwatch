import unittest

from portwatch.services import identify


class IdentifyTests(unittest.TestCase):
    def test_ssh_banner(self):
        self.assertEqual(
            identify(2222, b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"),
            ("ssh", "OpenSSH 9.2p1"),
        )

    def test_http_with_server_header(self):
        raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\n\r\n"
        self.assertEqual(identify(9999, raw), ("http", "nginx/1.22.1"))

    def test_http_without_server_header(self):
        self.assertEqual(identify(9999, b"HTTP/1.0 404 Not Found\r\n\r\n"), ("http", "status 404"))

    def test_ftp_and_smtp_greetings(self):
        self.assertEqual(identify(2121, b"220 (vsFTPd 3.0.3)\r\n"), ("ftp", "(vsFTPd 3.0.3)"))
        self.assertEqual(
            identify(2525, b"220 mail.lan ESMTP Postfix\r\n"), ("smtp", "mail.lan ESMTP Postfix")
        )

    def test_vnc_and_mysql(self):
        self.assertEqual(identify(1, b"RFB 003.008\n"), ("vnc", "protocol 003.008"))
        mysql = b"\x4a\x00\x00\x00\x0a8.0.35\x00\x08\x00\x00\x00"
        self.assertEqual(identify(1, mysql), ("mysql", "8.0.35"))

    def test_falls_back_to_the_port_number(self):
        self.assertEqual(identify(5432, b""), ("postgres", ""))
        self.assertEqual(identify(54321, b""), (None, ""))

    def test_banner_beats_port_number(self):
        self.assertEqual(identify(80, b"SSH-2.0-dropbear_2022.83\r\n")[0], "ssh")

    def test_binary_junk_does_not_crash(self):
        self.assertEqual(identify(40000, bytes(range(256))), (None, ""))


if __name__ == "__main__":
    unittest.main()
