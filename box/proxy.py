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
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
import zlib

INSPECT = "api.anthropic.com"
MAX_REQUEST = 64 * 1024 * 1024
MAX_HELD = 256 * 1024 * 1024  # across all connections
MAX_CONNECTIONS = 128
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
ONCE = ("host", "content-length", "transfer-encoding", "content-encoding", "expect")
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
        self.reader, self.writer, self.buffer = reader, writer, bytearray()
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
        self.hold(data)

    held = 0  # bytes waiting in memory, shared by all connections

    def hold(self, data):
        Opened.held += len(data)
        self.buffer += data
        if Opened.held > MAX_HELD:
            raise ValueError("too much at once")

    def release(self):
        Opened.held -= len(self.buffer)
        self.buffer.clear()

    def take(self, size):
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        Opened.held -= len(data)
        return data

    async def until(self, mark, limit):
        start = 0
        while (at := self.buffer.find(mark, start)) < 0:
            if len(self.buffer) > limit:
                raise ValueError("request too large")
            start = max(0, len(self.buffer) - len(mark))
            await self.more()
        return self.take(at + len(mark))

    async def exactly(self, size):
        while len(self.buffer) < size:
            await self.more()
        return self.take(size)

    async def request(self):
        """One whole HTTP request: (raw bytes, method, path, body).

        Strict on purpose: anything the real server might read differently is refused."""
        head = await self.until(b"\r\n\r\n", 131072)
        first, *lines = head[:-4].decode("latin-1").split("\r\n")
        start = re.fullmatch(r"([A-Z]{1,10}) (/[\x21-\x7e]*) HTTP/1\.1", first)
        headers = {}
        for line in lines:
            name, colon, value = line.partition(":")
            name = name.lower()
            if not colon or not HEADER_NAME.fullmatch(name) or re.search(r"[\r\n\0]", value) \
                    or (name in ONCE and name in headers):
                raise ValueError("unsupported request")
            headers[name] = value.strip(" \t").lower()
        if not start or headers.get("host") not in (INSPECT, INSPECT + ":443") or "upgrade" in headers \
                or ("content-length" in headers and "transfer-encoding" in headers):
            raise ValueError("unsupported request")
        if "expect" in headers:
            await self.step(self.tls.write, b"HTTP/1.1 100 Continue\r\n\r\n")
            head = re.sub(rb"(?i)\r\nexpect:[^\r]*", b"", head, count=1)
        raw = body = b""
        if "transfer-encoding" in headers:
            if headers["transfer-encoding"] != "chunked":
                raise ValueError("unsupported request")
            whole, content, size = bytearray(), bytearray(), 1
            while size:
                line = await self.until(b"\r\n", 32)
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}\r\n", line):
                    raise ValueError("unsupported request")
                size = int(line, 16)
                if len(whole) + size > MAX_REQUEST:
                    raise ValueError("request too large")
                chunk = await self.exactly(size + 2)
                if chunk[-2:] != b"\r\n":
                    raise ValueError("unsupported request")
                whole += line + chunk
                content += chunk[:-2]
            raw, body = bytes(whole), bytes(content)
        elif "content-length" in headers:
            if not re.fullmatch(r"[0-9]{1,9}", headers["content-length"]) or int(headers["content-length"]) > MAX_REQUEST:
                raise ValueError("unsupported request")
            raw = body = await self.exactly(int(headers["content-length"]))
        encoding = headers.get("content-encoding", "identity")
        if encoding == "gzip":
            unzip = zlib.decompressobj(31)
            body = await asyncio.to_thread(unzip.decompress, body, MAX_REQUEST)
            if not unzip.eof or unzip.unconsumed_tail or unzip.unused_data:
                raise ValueError("request too large")
        elif encoding != "identity":
            raise ValueError("unsupported request")
        return head + raw, start[1], start[2].split("?")[0][:100], body


class Proxy:
    def __init__(self, patterns, log_path, context=None, secrets=(), keep=None):
        self.patterns = patterns
        self.context, self.secrets, self.keep, self.kept = context, secrets, keep, 0
        self.log = open(log_path, "a", buffering=1)
        self.entries, self.count = {}, 0

    def write(self, entry):
        """Record a connection: once when it opens, and again, replacing that, when it ends."""
        entry["seconds"] = round(time.time() - entry["time"], 1)
        try:
            self.log.write(json.dumps(entry) + "\n")
        except OSError:
            os._exit(1)  # nothing leaves unless it can be written down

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
        self.count += 1
        entry = {"id": self.count, "time": time.time(), "host": "?", "port": 0, "sent": 0, "received": 0}
        upstream = None
        self.entries[id(entry)] = entry
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            method, target, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
            if method != "CONNECT":
                entry["host"] = target[:200]
                return await self.refuse(writer, entry, "only HTTPS is allowed")
            host, _, port = target.rpartition(":")
            if len(host) > 253 or len(self.entries) > MAX_CONNECTIONS:
                entry["host"] = normalize(host)[:253]
                return await self.refuse(writer, entry, "too long or too many at once")
            entry["host"], entry["port"] = normalize(host), int(port)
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
            self.write(entry)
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

        def leak(raw, body):
            return next((name for name, value in self.secrets if value in raw or (body not in raw and value in body)), None)

        async def replies():
            while data := await up_reader.read(65536):
                entry["received"] += len(data)
                await box.step(box.tls.write, data)

        async def requests():
            while True:
                try:
                    raw, method, path, body = await box.request()
                except (ValueError, zlib.error):
                    entry["blocked"] = "it was not a plain web request"
                    await box.step(box.tls.write, b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    return
                found = await asyncio.to_thread(leak, raw, body) if self.secrets else None
                if found is not None:
                    entry["blocked"], entry["file"] = "it contained a secret from a hidden file", found
                    text = b'{"type":"error","error":{"type":"permission_error","message":"tattlebox stopped this: it contains a secret from a hidden file"}}'
                    await box.step(box.tls.write, b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
                                   b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(text) + text)
                    return
                kind = f"{method} {path}"
                if kind not in entry["requests"] and len(entry["requests"]) >= 40:
                    kind = "OTHER /other"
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
            box.release()

    def flush(self):
        for entry in list(self.entries.values()):
            if entry["host"] != "?":
                self.write(entry)
        self.log.write('{"end": true}\n')  # its absence tells the host that the record was cut short
        self.log.flush()


async def main():
    patterns = [p for p in os.environ.get("TATTLEBOX_ALLOW", "").split(",") if p]
    directory = sys.argv[1]
    with open("/secrets", "rb") as handle:
        lines = [line.split(b"\t", 1) for line in handle.read().split(b"\n") if line]
        secrets = [(name.decode(errors="replace"), value) for name, value in lines]
    keep = os.path.join(directory, "sent") if os.environ.get("TATTLEBOX_KEEP") == "1" else None
    if keep:
        os.mkdir(keep)
    proxy = Proxy(patterns, os.path.join(directory, "connections.jsonl"), make_certificate(directory),
                  secrets, keep)
    def finish(*_):
        proxy.flush()
        os._exit(0)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, finish)  # not through the event loop, which the box could keep busy
    await asyncio.start_server(proxy.handle, "0.0.0.0", 3128, limit=131072)
    open(os.path.join(directory, "ready"), "w").close()
    while True:
        await asyncio.sleep(0.5)


if __name__ == "__main__":
    asyncio.run(main())
