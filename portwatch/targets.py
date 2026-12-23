"""Turning what the user typed into hosts and ports."""

import ipaddress
import re
import socket

# the ports people actually run things on
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 119, 123, 135, 137, 139, 143,
    161, 179, 389, 443, 445, 465, 500, 514, 515, 543, 548, 554, 587, 631, 636,
    873, 990, 993, 995, 1025, 1080, 1194, 1433, 1434, 1521, 1099, 1701, 1723, 1883,
    2049, 2082, 2083, 2181, 2222, 2375, 2376, 3000, 3128, 3268, 3306, 3389, 3690,
    4443, 4444, 5000, 5060, 5222, 5432, 5555, 5601, 5672, 5900, 5984, 5985,
    5986, 6000, 6379, 6443, 6667, 7000, 7001, 8000, 8008, 8080, 8081, 8086, 8088,
    8443, 8444, 8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 9999, 10000,
    11211, 15672, 27017, 32400, 49152,
]

MAX_HOSTS = 4096

_LAST_OCTET_RANGE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")


class TargetError(ValueError):
    pass


def _port(text):
    try:
        number = int(text)
    except ValueError:
        raise TargetError(f"{text.strip()!r} is not a port number") from None
    if not 1 <= number <= 65535:
        raise TargetError(f"port {number} is out of range (1-65535)")
    return number


def parse_ports(spec):
    """'22,80,8000-8100', 'top100' and 'all' all work, and can be mixed."""
    ports = set()
    for part in spec.lower().split(","):
        part = part.strip()
        if not part:
            continue
        if part == "all":
            ports.update(range(1, 65536))
        elif part == "top100":
            ports.update(TOP_PORTS)
        elif "-" in part:
            low, high = (_port(side) for side in part.split("-", 1))
            if low > high:
                raise TargetError(f"bad port range {part!r}")
            ports.update(range(low, high + 1))
        else:
            ports.add(_port(part))
    if not ports:
        raise TargetError("no ports given")
    return sorted(ports)


def is_private(address):
    return address.is_private or address.is_loopback or address.is_link_local


def expand(text, allow_public=False):
    """One IP, a hostname, a network (192.168.1.0/24) or 192.168.1.10-50."""
    text = text.strip()
    if not text:
        raise TargetError("no target given")

    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise TargetError(f"{text!r} is not a valid network") from None
        if network.version != 4:
            raise TargetError("only IPv4 targets are supported")
        if network.num_addresses > MAX_HOSTS:
            raise TargetError(f"{text} has too many hosts (limit is {MAX_HOSTS})")
        hosts = list(network.hosts()) or [network.network_address]
    elif _LAST_OCTET_RANGE.match(text):
        prefix, first, last = _LAST_OCTET_RANGE.match(text).groups()
        first, last = int(first), int(last)
        if last > 255 or first > last:
            raise TargetError(f"bad address range {text!r}")
        hosts = [ipaddress.ip_address(f"{prefix}{n}") for n in range(first, last + 1)]
    else:
        hosts = [_single(text)]

    if not allow_public:
        outside = [h for h in hosts if not is_private(h)]
        if outside:
            raise TargetError(
                f"{outside[0]} is not a private address. portwatch only scans your own "
                "network by default, use --allow-public if you own it"
            )
    return [str(h) for h in hosts]


def _single(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        try:
            address = ipaddress.ip_address(socket.gethostbyname(text))
        except (OSError, UnicodeError):
            raise TargetError(f"can't resolve {text!r}") from None
    if address.version != 4:
        raise TargetError("only IPv4 targets are supported")
    return address


def local_ips():
    """Addresses of this machine on the network, best guess first."""
    found = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))  # UDP, nothing is actually sent
            found.append(sock.getsockname()[0])
    except OSError:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in found and not ip.startswith("127."):
                found.append(ip)
    except OSError:
        pass
    return found
