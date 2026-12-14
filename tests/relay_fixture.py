"""Run the real relay with a deterministic, IPv6-first test hostname."""
import runpy
import socket
from pathlib import Path
from unittest.mock import patch

getaddrinfo = socket.getaddrinfo


def fixture_addresses(host, port, *args, **kwargs):
    if host == "dualstack.company.test":
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::123", port or 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.123", port or 0)),
        ]
    return getaddrinfo(host, port, *args, **kwargs)


if __name__ == "__main__":
    relay = Path(__file__).resolve().parents[1] / "android/app/src/main/assets/udp_relay.py"
    with patch.object(socket, "getaddrinfo", fixture_addresses):
        runpy.run_path(str(relay), run_name="__main__")
