#!/usr/bin/python3
"""OpenSSH password prompt bridge; credentials never appear in argv or files."""
import json
import os
import socket
import sys


def main():
    request = {
        "token": os.environ.get("COMPANY_CONNECT_TOKEN", ""),
        "stage": os.environ.get("COMPANY_CONNECT_STAGE", ""),
        "prompt": sys.argv[1] if len(sys.argv) > 1 else "",
    }
    try:
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(30)
            connection.connect(os.environ["COMPANY_CONNECT_SOCKET"])
            connection.sendall(json.dumps(request).encode() + b"\n")
            data = bytearray()
            while b"\n" not in data and len(data) < 32768:
                part = connection.recv(4096)
                if not part:
                    break
                data.extend(part)
            result = json.loads(data)
            if not result.get("ok"):
                return 1
            sys.stdout.write(result["answer"] + "\n")
            return 0
    except Exception:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
