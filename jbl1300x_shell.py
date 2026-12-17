#!/usr/bin/env python3
"""Interactive or one-shot shell client for the JBL 1300X persistent root listener."""
import argparse
import socket
import sys
import threading
import time


def write_stdout(data):
    stream = getattr(sys.stdout, "buffer", sys.stdout)
    stream.write(data)
    stream.flush()


def main():
    ap = argparse.ArgumentParser(description="Connect to a JBL 1300X token-gated root shell")
    ap.add_argument("--target", required=True, help="target IPv4 address")
    ap.add_argument("--port", type=int, default=12345, help="listener port (default: 12345)")
    ap.add_argument("--token", required=True, help="listener token printed by jbl1300x_root.py")
    ap.add_argument("-c", "--command", help="run one command and exit")
    args = ap.parse_args()

    s = socket.create_connection((args.target, args.port), timeout=8)
    try:
        s.sendall((args.token + "\n").encode())
        s.settimeout(3)
        first = b""
        while b"\n" not in first and len(first) < 128:
            chunk = s.recv(128)
            if not chunk:
                break
            first += chunk
        if b"OK" not in first:
            sys.stderr.write("Authentication failed: %r\n" % first)
            sys.exit(1)

        if args.command:
            s.sendall((args.command + "\nexit\n").encode())
            s.settimeout(3)
            out = b""
            while True:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                out += chunk
            write_stdout(out)
            return

        # Interactive mode: use a stdin reader thread instead of select() on
        # sys.stdin, because Windows select() only supports sockets.
        write_stdout(first)
        s.settimeout(None)

        def stdin_reader():
            try:
                while True:
                    line = sys.stdin.buffer.readline()
                    if not line:
                        break
                    try:
                        s.sendall(line)
                    except OSError:
                        break
            except Exception:
                pass
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        threading.Thread(target=stdin_reader, daemon=True).start()
        try:
            while True:
                data = s.recv(4096)
                if not data:
                    break
                write_stdout(data)
        except KeyboardInterrupt:
            pass
    finally:
        try:
            s.close()
        except OSError:
            pass


if __name__ == "__main__":
    main()
