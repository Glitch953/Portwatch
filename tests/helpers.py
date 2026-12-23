import asyncio
import socket
import threading


class FakeServers:
    """A few tiny TCP servers on 127.0.0.1, running in a background thread."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.servers = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def add(self, greeting=None, reply=None):
        """greeting is sent right away, reply is sent after a full HTTP request."""

        async def handle(reader, writer):
            try:
                if greeting:
                    writer.write(greeting)
                    await writer.drain()
                if reply:
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(reply)
                    await writer.drain()
                else:
                    await asyncio.sleep(0.3)
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        async def start():
            return await asyncio.start_server(handle, "127.0.0.1", 0)

        server = asyncio.run_coroutine_threadsafe(start(), self.loop).result(5)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    def stop_listening(self, index):
        """Close one server, like a service that was shut down."""
        server = self.servers[index]
        asyncio.run_coroutine_threadsafe(self._shutdown(server), self.loop).result(5)

    @staticmethod
    async def _shutdown(server):
        server.close()
        await server.wait_closed()

    def close(self):
        for server in self.servers:
            self.loop.call_soon_threadsafe(server.close)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)


def closed_port():
    """A port nothing is listening on (for a moment, anyway)."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


SSH = b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"
NGINX = b"HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\nContent-Length: 0\r\n\r\n"
