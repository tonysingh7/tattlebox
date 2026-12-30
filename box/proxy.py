"""Allowlisting, logging HTTPS proxy. Standard library only.

Accepts CONNECT to port 443 on allowed hostnames, refuses everything else, and
writes one JSON line per connection. It never decrypts traffic.
"""
import asyncio
import ipaddress
import json
import os
import signal
import socket
import sys
import time

NAT64 = ipaddress.ip_network("64:ff9b::/96")


def normalize(host):
    return host.strip().strip("[]").rstrip(".").lower()


def host_allowed(host, patterns):
    host = normalize(host)
    for pattern in patterns:
        pattern = normalize(pattern)
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def is_public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip in NAT64:
            return False
    return ip.is_global and not ip.is_multicast


def server_name(hello):
    """The server name in a TLS ClientHello handshake message, or None."""
    try:
        if hello[0] != 1:
            return None
        at = 4 + 2 + 32
        at += 1 + hello[at]
        at += 2 + int.from_bytes(hello[at:at + 2], "big")
        at += 1 + hello[at]
        end = at + 2 + int.from_bytes(hello[at:at + 2], "big")
        at += 2
        while at + 4 <= min(end, len(hello)):
            kind, size = (int.from_bytes(hello[i:i + 2], "big") for i in (at, at + 2))
            if kind == 0:
                length = int.from_bytes(hello[at + 7:at + 9], "big")
                return normalize(hello[at + 9:at + 9 + length].decode("ascii"))
            at += 4 + size
    except (IndexError, UnicodeDecodeError):
        pass
    return None


async def read_hello(reader):
    """Read the first TLS message. Returns the raw bytes and the name inside."""
    raw = message = b""
    while len(message) < 4 or len(message) < 4 + int.from_bytes(message[1:4], "big"):
        header = await reader.readexactly(5)
        size = int.from_bytes(header[3:5], "big")
        if header[0] != 22 or not 0 < size <= 16640 or len(raw) > 65536:
            return raw + header, None
        body = await reader.readexactly(size)
        raw, message = raw + header + body, message + body
    return raw, server_name(message)


class Proxy:
    def __init__(self, patterns, log_path):
        self.patterns = patterns
        self.log = open(log_path, "a", buffering=1)
        self.entries = {}

    def write(self, entry):
        entry["seconds"] = round(time.time() - entry["time"], 1)
        self.log.write(json.dumps(entry) + "\n")

    async def refuse(self, writer, entry, reason, status="403 Forbidden"):
        entry["blocked"] = reason
        body = f"tattlebox blocked {entry['host']}: {reason}\n".encode()
        writer.write(f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()

    async def pump(self, reader, writer, entry, key):
        while data := await reader.read(65536):
            entry[key] += len(data)
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()

    async def handle(self, reader, writer):
        entry = {"time": time.time(), "host": "?", "port": 0, "sent": 0, "received": 0}
        upstream = None
        self.entries[id(entry)] = entry
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            method, target, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
            if method != "CONNECT":
                entry["host"] = target[:200]
                return await self.refuse(writer, entry, "only HTTPS is allowed")
            host, _, port = target.rpartition(":")
            entry["host"], entry["port"] = normalize(host)[:253], int(port)
            if entry["port"] != 443:
                return await self.refuse(writer, entry, "only port 443 is allowed")
            if not host_allowed(host, self.patterns):
                return await self.refuse(writer, entry, "not on the allowlist")
            infos = await asyncio.get_running_loop().getaddrinfo(
                entry["host"], 443, type=socket.SOCK_STREAM)
            # Check the resolved address and connect to that same address, so a
            # hostname cannot be pointed at the local network.
            addresses = [i[4][0] for i in infos if is_public(i[4][0])]
            if not addresses:
                return await self.refuse(writer, entry, "resolves to a private address")
            for address in addresses:
                try:
                    up_reader, upstream = await asyncio.wait_for(
                        asyncio.open_connection(address, 443), 10)
                    break
                except (OSError, asyncio.TimeoutError):
                    continue
            if upstream is None:
                entry["error"] = "could not connect"
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return await writer.drain()
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            hello, name = await asyncio.wait_for(read_hello(reader), 15)
            if name != entry["host"]:
                entry["blocked"] = "the encrypted request was for a different site"
                return
            upstream.write(hello)
            entry["sent"] = len(hello)
            await asyncio.gather(self.pump(reader, upstream, entry, "sent"),
                                 self.pump(up_reader, writer, entry, "received"))
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError) as error:
            entry["error"] = type(error).__name__
        finally:
            self.entries.pop(id(entry), None)
            if entry["host"] != "?":
                self.write(entry)
            for stream in (writer, upstream):
                if stream:
                    stream.close()

    def flush(self):
        for entry in list(self.entries.values()):
            if entry["host"] != "?":
                self.write(entry)
        self.log.flush()


async def main():
    patterns = [p for p in os.environ.get("TATTLEBOX_ALLOW", "").split(",") if p]
    directory = sys.argv[1]
    proxy = Proxy(patterns, os.path.join(directory, "connections.jsonl"))
    server = await asyncio.start_server(proxy.handle, "0.0.0.0", 3128)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    open(os.path.join(directory, "ready"), "w").close()
    await stop.wait()
    server.close()
    proxy.flush()
    os._exit(0)


if __name__ == "__main__":
    asyncio.run(main())
