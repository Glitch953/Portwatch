"""Plain TCP connect scan with a short banner grab."""

import asyncio
from dataclasses import dataclass

from . import services

# these usually answer a HEAD request but say nothing on their own
WEB_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888}


@dataclass
class OpenPort:
    port: int
    service: str
    detail: str


async def _read(reader, wait):
    try:
        return await asyncio.wait_for(reader.read(1024), wait)
    except (asyncio.TimeoutError, OSError):
        return b""


async def probe(host, port, timeout=1.0, banner_wait=0.6):
    """Returns an OpenPort if something accepts the connection, otherwise None."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (asyncio.TimeoutError, OSError):
        return None

    banner = b""
    try:
        # most services (ssh, ftp, smtp...) greet first, web servers wait for us
        if port not in WEB_PORTS:
            banner = await _read(reader, banner_wait)
        if not banner:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            await writer.drain()
            banner = await _read(reader, banner_wait)
    except OSError:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    service, detail = services.identify(port, banner)
    return OpenPort(port, service, detail)


async def scan(hosts, ports, timeout=1.0, concurrency=300, on_progress=None):
    """Returns {host: [OpenPort, ...]} for hosts that have at least one open port."""
    jobs = ((host, port) for host in hosts for port in ports)
    total = len(hosts) * len(ports)
    found = {}
    done = 0

    async def worker():
        nonlocal done
        for host, port in jobs:  # all workers pull from the same generator
            hit = await probe(host, port, timeout)
            if hit:
                found.setdefault(host, []).append(hit)
            done += 1
            if on_progress and done % 25 == 0:
                on_progress(done, total)

    await asyncio.gather(*(worker() for _ in range(min(concurrency, total))))
    for hits in found.values():
        hits.sort(key=lambda hit: hit.port)
    return found
