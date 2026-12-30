"""Allowlisting, logging HTTPS proxy. Standard library only.

Accepts CONNECT to port 443 on allowed hostnames, refuses everything else, and
writes one JSON line per connection. Traffic to Claude's API is opened here, on this
computer, to record what kind of requests are made and to stop hidden secrets from
leaving. It is then sent on unchanged. Everything else stays encrypted.
"""
import asyncio
import ipaddress
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import time
import zlib

INSPECT = "api.anthropic.com"
MAX_REQUEST = 64 * 1024 * 1024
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


def make_certificate(directory):
    """A throwaway certificate for this session. The key never leaves this container."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-days", "30", "-subj", "/CN=tattlebox session", "-keyout", "/tmp/key",
                    "-out", "/tmp/cert", "-addext", f"subjectAltName=DNS:{INSPECT}"],
                   check=True, capture_output=True)
    with open("/tmp/cert") as source, open(os.path.join(directory, "ca.pem"), "w") as target:
        target.write(source.read())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/tmp/cert", "/tmp/key")
    context.set_alpn_protocols(["http/1.1"])
    return context


class Opened:
    """The box's side of an inspected connection: TLS that ends here."""

    def __init__(self, context, reader, writer, hello):
        self.reader, self.writer, self.buffer = reader, writer, b""
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.incoming.write(hello)
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)

    async def step(self, action, *args):
        while True:
            try:
                result = action(*args)
            except ssl.SSLWantReadError:
                await self.push()
                data = await self.reader.read(65536)
                if not data:
                    raise asyncio.IncompleteReadError(b"", None)
                self.incoming.write(data)
                continue
            await self.push()
            return result

    async def push(self):
        self.writer.write(self.outgoing.read())
        await self.writer.drain()

    async def more(self):
        data = await self.step(self.tls.read, 65536)
        if not data:
            raise asyncio.IncompleteReadError(b"", None)
        self.buffer += data

    async def until(self, mark, limit):
        while mark not in self.buffer:
            if len(self.buffer) > limit:
                raise ValueError("request too large")
            await self.more()
        return self.take(self.buffer.index(mark) + len(mark))

    async def exactly(self, size):
        if size > MAX_REQUEST:
            raise ValueError("request too large")
        parts, have = [self.buffer], len(self.buffer)
        while have < size:
            self.buffer = b""
            await self.more()
            parts.append(self.buffer)
            have += len(self.buffer)
        self.buffer = b"".join(parts)
        return self.take(size)

    def take(self, size):
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    async def request(self):
        """One whole HTTP request: (raw bytes, method, path, body)."""
        head = await self.until(b"\r\n\r\n", 131072)
        first, *lines = head[:-4].decode("latin-1").split("\r\n")
        method, target, version = first.split(" ")
        pairs = [line.split(":", 1) for line in lines]
        headers = {name.strip().lower(): value.strip().lower() for name, value in pairs}
        lengths = [name for name, _ in pairs if name.strip().lower() in ("content-length", "transfer-encoding")]
        if version != "HTTP/1.1" or len(lengths) > 1 or "upgrade" in headers:
            raise ValueError("unsupported request")
        raw = body = b""
        if "transfer-encoding" in headers:
            if headers["transfer-encoding"] != "chunked":
                raise ValueError("unsupported request")
            raws, bodies, total = [], [], 0
            while True:
                line = await self.until(b"\r\n", 1024)
                size = int(line.split(b";")[0], 16)
                total += size
                if size < 0 or total > MAX_REQUEST:
                    raise ValueError("request too large")
                chunk = await self.exactly(size + 2)
                raws += [line, chunk]
                bodies.append(chunk[:-2])
                if size == 0:
                    if chunk != b"\r\n":
                        raise ValueError("unsupported request")
                    break
            raw, body = b"".join(raws), b"".join(bodies)
        elif "content-length" in headers:
            if not headers["content-length"].isdigit():
                raise ValueError("unsupported request")
            raw = body = await self.exactly(int(headers["content-length"]))
        encoding = headers.get("content-encoding", "identity")
        if encoding == "gzip":
            unzip = zlib.decompressobj(31)
            body = unzip.decompress(body, MAX_REQUEST)
            if unzip.unconsumed_tail or unzip.unused_data:
                raise ValueError("request too large")
        elif encoding != "identity":
            raise ValueError("unsupported request")
        return head + raw, method[:10], target.split("?")[0][:100], body


class Proxy:
    def __init__(self, patterns, log_path, context=None, secrets=(), keep=None):
        self.patterns = patterns
        self.context, self.secrets, self.keep, self.kept = context, secrets, keep, 0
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
            inspect = self.context and entry["host"] == INSPECT
            for address in addresses:
                try:
                    up_reader, upstream = await asyncio.wait_for(
                        asyncio.open_connection(
                            address, 443, **({"ssl": ssl.create_default_context(),
                                              "server_hostname": INSPECT} if inspect else {})), 10)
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
            if inspect:
                return await self.inspect(Opened(self.context, reader, writer, hello),
                                          up_reader, upstream, entry)
            upstream.write(hello)
            entry["sent"] = len(hello)
            await asyncio.gather(self.pump(reader, upstream, entry, "sent"),
                                 self.pump(up_reader, writer, entry, "received"))
        except (OSError, ValueError, zlib.error, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError) as error:
            entry["error"] = type(error).__name__
        finally:
            self.entries.pop(id(entry), None)
            if entry["host"] != "?":
                self.write(entry)
            for stream in (writer, upstream):
                if stream:
                    stream.close()

    async def inspect(self, box, up_reader, upstream, entry):
        await asyncio.wait_for(box.step(box.tls.do_handshake), 15)
        entry["requests"] = {}

        async def replies():
            while data := await up_reader.read(65536):
                entry["received"] += len(data)
                await box.step(box.tls.write, data)

        async def requests():
            while True:
                raw, method, path, body = await box.request()
                if any(secret in raw or secret in body for secret in self.secrets):
                    entry["blocked"] = "it contained a secret from a hidden file"
                    text = b'{"type":"error","error":{"type":"permission_error","message":"tattlebox stopped this: it contains a secret from a hidden file"}}'
                    await box.step(box.tls.write, b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
                                   b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(text) + text)
                    return
                kind = f"{method} {path}"
                if kind in entry["requests"] or len(entry["requests"]) < 40:
                    row = entry["requests"].setdefault(kind, [0, 0])
                    row[0] += 1
                    row[1] += len(raw)
                if self.keep and self.kept < 500:
                    self.kept += 1
                    with open(os.path.join(self.keep, f"{self.kept:03}"), "wb") as handle:
                        handle.write(kind.encode() + b"\n\n" + body)
                entry["sent"] += len(raw)
                upstream.write(raw)
                await upstream.drain()

        tasks = [asyncio.create_task(replies()), asyncio.create_task(requests())]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def flush(self):
        for entry in list(self.entries.values()):
            if entry["host"] != "?":
                self.write(entry)
        self.log.flush()


async def main():
    patterns = [p for p in os.environ.get("TATTLEBOX_ALLOW", "").split(",") if p]
    directory = sys.argv[1]
    with open("/secrets", "rb") as handle:
        secrets = [line for line in handle.read().split(b"\n") if line]
    keep = os.path.join(directory, "sent") if os.environ.get("TATTLEBOX_KEEP") == "1" else None
    if keep:
        os.mkdir(keep)
    proxy = Proxy(patterns, os.path.join(directory, "connections.jsonl"), make_certificate(directory),
                  secrets, keep)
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
