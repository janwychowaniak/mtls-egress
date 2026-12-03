#!/usr/bin/env python3
"""The moving parts of the fake upstream, for the mtls-egress tests.

  fakeup.py proxy  --listen HOST:PORT --ident NAME [--deny HOST]... [--hangup HOST]...
      A plain CONNECT proxy, run behind stunnel in server mode (upstream.sh).
      CONNECT host:port gets 200, then bytes go both ways; a half-close on
      either side is passed on, and the other direction keeps flowing. A
      denied host gets 403; for a hangup host the proxy closes without a word.
  fakeup.py target --listen HOST:PORT --ident NAME
                   [--tls-listen HOST:PORT --tls-cert FILE --tls-key FILE]
                   [--tls-hangup-listen HOST:PORT]
      HTTP/1.1 with keep-alive. GET /bytes/N answers N bytes, anything else
      "hello from NAME". It reads a whole request before it answers. The TLS
      listener serves the same over HTTPS; the hangup listener completes TLS
      and closes without an HTTP answer.
  fakeup.py hold --tunnel HOST:PORT --target HOST:PORT --count N [--hold SECONDS]
                 [--request PATH]
      Opens up to N connections through the tunnel, one after another, each
      with an answered CONNECT, stops at the first that fails, and keeps the
      rest open: established=, failure=, holding, released. With --request,
      each open connection then carries one GET of PATH: requests=.
  fakeup.py client --tunnel HOST:PORT --target HOST:PORT --path P [--path P]...
                   [--pause SECONDS] [--half-close]
      A client of the tunnel: CONNECT through it, then the requests, one per
      --path, on the same connection. With --half-close the last request asks
      for Connection: close and the client shuts its sending side right after
      it. It prints key=value lines: local=, connect=, response=.
"""
import argparse
import re
import socket
import ssl
import sys
import threading
import time


def say(text):
    print(text, flush=True)


class Reader:
    """Buffered reads from a socket: a head up to the blank line, N bytes, the rest."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("connection closed")
        self.buf += chunk

    def head(self):
        while b"\r\n\r\n" not in self.buf:
            self._fill()
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        return head.decode("latin-1")

    def exactly(self, n):
        while len(self.buf) < n:
            self._fill()
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def rest(self):
        data, self.buf = self.buf, b""
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
        return data


def listen(spec):
    host, port = spec.rsplit(":", 1)
    srv = socket.create_server((host, int(port)), reuse_port=False, backlog=512)
    return srv


def serve(spec, handler, *args):
    srv = listen(spec)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handler, args=(conn, *args), daemon=True).start()


# --- proxy -------------------------------------------------------------------

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def answer(conn, status):
    conn.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())


def proxy_conn(conn, ident, deny, hangup=frozenset()):
    with conn:
        reader = Reader(conn)
        try:
            head = reader.head()
        except (EOFError, OSError):
            return
        parts = head.split("\r\n", 1)[0].split()
        if len(parts) != 3 or parts[0] != "CONNECT":
            answer(conn, "405 Method Not Allowed")
            return
        target = parts[1]
        host, _, port = target.rpartition(":")
        if host in deny:
            say(f"{ident} deny {target}")
            answer(conn, "403 Forbidden")
            return
        if host in hangup:
            say(f"{ident} hangup {target}")
            return
        try:
            up = socket.create_connection((host, int(port)), timeout=10)
        except (OSError, ValueError):
            say(f"{ident} unreachable {target}")
            answer(conn, "502 Bad Gateway")
            return
        up.settimeout(None)
        say(f"{ident} connect {target}")
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if reader.buf:
            up.sendall(reader.buf)
        back = threading.Thread(target=pipe, args=(up, conn), daemon=True)
        back.start()
        pipe(conn, up)
        back.join()
        up.close()


# --- target ------------------------------------------------------------------

def target_conn(conn, ident):
    with conn:
        reader = Reader(conn)
        while True:
            try:
                head = reader.head()
            except (EOFError, OSError):
                return
            method, path = head.split("\r\n", 1)[0].split(" ")[:2]
            say(f"{ident} {method} {path}")
            if path.startswith("/bytes/"):
                body = b"x" * int(path[len("/bytes/"):])
            else:
                body = f"hello from {ident}\n".encode()
            close = "connection: close" in head.lower()
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + (b"Connection: close\r\n" if close else b"")
                + b"\r\n" + body)
            if close:
                return


def tls_target_conn(conn, ident, ctx):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
    except (ssl.SSLError, OSError):
        conn.close()
        return
    target_conn(tls, ident)


def hangup_conn(conn, ctx):
    try:
        tls = ctx.wrap_socket(conn, server_side=True)
        tls.close()
    except (ssl.SSLError, OSError):
        conn.close()


def target(args):
    if args.tls_listen or args.tls_hangup_listen:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        if args.tls_listen:
            threading.Thread(target=serve, args=(args.tls_listen, tls_target_conn, args.ident, ctx),
                             daemon=True).start()
        if args.tls_hangup_listen:
            threading.Thread(target=serve, args=(args.tls_hangup_listen, hangup_conn, ctx),
                             daemon=True).start()
    serve(args.listen, target_conn, args.ident)


# --- hold: many connections at once ----------------------------------------

def hold(args):
    host, port = args.tunnel.rsplit(":", 1)
    held, failure = [], None
    for i in range(args.count):
        try:
            sock = socket.create_connection((host, int(port)), timeout=args.timeout)
            sock.sendall(f"CONNECT {args.target} HTTP/1.1\r\nHost: {args.target}\r\n\r\n".encode())
            status = Reader(sock).head().split("\r\n", 1)[0]
        except (EOFError, OSError) as err:
            failure = f"{type(err).__name__} at={i + 1}"
            break
        if status.split()[1:2] != ["200"]:
            failure = f"status {status!r} at={i + 1}"
            break
        held.append(sock)
    say(f"established={len(held)}")
    say(f"failure={failure or 'none'}")
    if args.request:
        answered = 0
        for sock in held:
            try:
                sock.sendall(f"GET {args.request} HTTP/1.1\r\nHost: {args.target}\r\n\r\n".encode())
                reader = Reader(sock)
                head = reader.head()
                length = int(re.search(r"(?im)^content-length:\s*(\d+)", head).group(1))
                reader.exactly(length)
                answered += 1
            except (EOFError, OSError, AttributeError):
                pass
        say(f"requests={answered}")
    say("holding")
    time.sleep(args.hold)
    for sock in held:
        sock.close()
    say("released")
    return 0


# --- client ------------------------------------------------------------------

def client(args):
    host, port = args.tunnel.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=args.timeout)
    local = sock.getsockname()
    say(f"local={local[0]}:{local[1]}")
    reader = Reader(sock)
    sock.sendall(f"CONNECT {args.target} HTTP/1.1\r\nHost: {args.target}\r\n\r\n".encode())
    try:
        status = reader.head().split("\r\n", 1)[0]
    except (EOFError, OSError) as err:
        say(f"connect=failed {type(err).__name__}")
        return 3
    say(f"connect={status}")
    if status.split()[1:2] != ["200"]:
        return 4
    for i, path in enumerate(args.path):
        if i:
            say("paused")
            time.sleep(args.pause)
        last = i == len(args.path) - 1
        if last and args.half_close:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {args.target}\r\nConnection: close\r\n\r\n".encode())
            sock.shutdown(socket.SHUT_WR)
            data = reader.rest()
            head, _, body = data.partition(b"\r\n\r\n")
            code = head.split(b" ")[1].decode() if head.count(b" ") else "none"
            say(f"response={code} bytes={len(body)}")
            continue
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {args.target}\r\n\r\n".encode())
        try:
            head = reader.head()
            length = 0
            for line in head.split("\r\n")[1:]:
                name, _, value = line.partition(":")
                if name.strip().lower() == "content-length":
                    length = int(value)
            body = reader.exactly(length)
        except (EOFError, OSError) as err:
            say(f"response=failed {type(err).__name__}")
            return 5
        say(f"response={head.split(' ')[1]} bytes={len(body)} body={body[:60].decode(errors='replace').strip()}")
    sock.close()
    return 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="role", required=True)
    p = sub.add_parser("proxy")
    p.add_argument("--listen", default="127.0.0.1:3128")
    p.add_argument("--ident", default="proxy")
    p.add_argument("--deny", action="append", default=[])
    p.add_argument("--hangup", action="append", default=[])
    t = sub.add_parser("target")
    t.add_argument("--listen", default="0.0.0.0:8080")
    t.add_argument("--ident", default="target")
    t.add_argument("--tls-listen")
    t.add_argument("--tls-hangup-listen")
    t.add_argument("--tls-cert")
    t.add_argument("--tls-key")
    h = sub.add_parser("hold")
    h.add_argument("--tunnel", required=True)
    h.add_argument("--target", required=True)
    h.add_argument("--count", type=int, required=True)
    h.add_argument("--hold", type=float, default=30)
    h.add_argument("--timeout", type=float, default=10)
    h.add_argument("--request")
    c = sub.add_parser("client")
    c.add_argument("--tunnel", required=True)
    c.add_argument("--target", required=True)
    c.add_argument("--path", action="append", required=True)
    c.add_argument("--pause", type=float, default=0)
    c.add_argument("--half-close", action="store_true")
    c.add_argument("--timeout", type=float, default=20)
    args = parser.parse_args()
    if args.role == "proxy":
        serve(args.listen, proxy_conn, args.ident, set(args.deny), set(args.hangup))
    elif args.role == "target":
        target(args)
    elif args.role == "hold":
        sys.exit(hold(args))
    else:
        sys.exit(client(args))


if __name__ == "__main__":
    main()
