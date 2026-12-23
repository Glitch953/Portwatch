"""Guessing what runs behind an open port."""

import re

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5000: "http-alt",
    5432: "postgres", 5672: "amqp", 5900: "vnc", 5984: "couchdb",
    6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9200: "elasticsearch", 11211: "memcached",
    15672: "rabbitmq", 27017: "mongodb",
}

_SSH = re.compile(rb"^SSH-\d\.\d+-(\S+)")
_HTTP = re.compile(rb"^HTTP/\d\.\d (\d{3})")
_SERVER = re.compile(rb"^server:[ \t]*(.+?)\r?$", re.I | re.M)
_FTP = re.compile(rb"^220[ -](.*ftp.*)$", re.I | re.M)
_SMTP = re.compile(rb"^220[ -](.*smtp.*)$", re.I | re.M)
_VNC = re.compile(rb"^RFB (\d{3}\.\d{3})")
_MYSQL = re.compile(rb"^.{3}\x00\x0a(\d+\.\d+\.\d+[^\x00]*)\x00", re.S)


def _text(raw, limit=60):
    return raw.decode("latin-1").strip()[:limit]


def identify(port, banner):
    """Returns (service, detail). The banner wins over the port number."""
    if match := _SSH.match(banner):
        return "ssh", _text(match.group(1)).replace("_", " ")
    if match := _HTTP.match(banner):
        server = _SERVER.search(banner)
        return "http", _text(server.group(1)) if server else f"status {match.group(1).decode()}"
    if match := _FTP.search(banner):
        return "ftp", _text(match.group(1))
    if match := _SMTP.search(banner):
        return "smtp", _text(match.group(1))
    if match := _VNC.match(banner):
        return "vnc", f"protocol {match.group(1).decode()}"
    if match := _MYSQL.match(banner):
        return "mysql", _text(match.group(1))
    return PORT_NAMES.get(port), ""
