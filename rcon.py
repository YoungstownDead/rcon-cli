#!/usr/bin/env python3
"""Minimal Python CLI for Source RCON servers.

Features:
- Single command mode: pass commands as positional args.
- Interactive mode: no commands passed, read from stdin until :q or Ctrl+C.
- Optional YAML config file compatible with this repository's rcon.yaml format.
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SERVERDATA_AUTH = 3
SERVERDATA_EXECCOMMAND = 2
SERVERDATA_RESPONSE_VALUE = 0
SERVERDATA_AUTH_RESPONSE = 2


@dataclass
class SessionConfig:
    address: str | None = None
    password: str | None = None
    timeout: float = 10.0


class RconError(Exception):
    """Raised for protocol and I/O errors."""


class SourceRconClient:
    def __init__(self, address: str, password: str, timeout: float = 10.0) -> None:
        self.address = address
        self.password = password
        self.timeout = timeout
        self._sock: socket.socket | None = None

    def __enter__(self) -> "SourceRconClient":
        self.connect()
        self.authenticate()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        self.close()

    def connect(self) -> None:
        host, port = split_host_port(self.address)
        sock = socket.create_connection((host, port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def authenticate(self) -> None:
        req_id = random.randint(1, 2_147_483_647)
        self._send_packet(req_id, SERVERDATA_AUTH, self.password)

        # Auth can return RESPONSE_VALUE and AUTH_RESPONSE packets; consume until auth response.
        while True:
            packet_id, packet_type, _ = self._recv_packet()
            if packet_type == SERVERDATA_AUTH_RESPONSE:
                if packet_id == -1:
                    raise RconError("authentication failed: invalid password")
                if packet_id != req_id:
                    raise RconError("authentication failed: request id mismatch")
                return

    def command(self, command: str) -> str:
        req_id = random.randint(1, 2_147_483_647)
        self._send_packet(req_id, SERVERDATA_EXECCOMMAND, command)

        # Some servers send multiple RESPONSE_VALUE frames for one command.
        parts: list[str] = []
        while True:
            packet_id, packet_type, body = self._recv_packet()
            if packet_id != req_id:
                continue
            if packet_type != SERVERDATA_RESPONSE_VALUE:
                continue
            if body == "":
                break
            parts.append(body)
            if len(body) < 4096:
                break
        return "".join(parts)

    def _send_packet(self, request_id: int, packet_type: int, body: str) -> None:
        if self._sock is None:
            raise RconError("client is not connected")
        payload = struct.pack("<ii", request_id, packet_type) + body.encode("utf-8") + b"\x00\x00"
        packet = struct.pack("<i", len(payload)) + payload
        self._sock.sendall(packet)

    def _recv_packet(self) -> tuple[int, int, str]:
        if self._sock is None:
            raise RconError("client is not connected")
        size_raw = recv_exact(self._sock, 4)
        (size,) = struct.unpack("<i", size_raw)
        if size < 10:
            raise RconError(f"invalid packet size: {size}")
        payload = recv_exact(self._sock, size)

        request_id, packet_type = struct.unpack("<ii", payload[:8])
        # Strip the two mandatory null terminators.
        body = payload[8:-2].decode("utf-8", errors="replace")
        return request_id, packet_type, body


def recv_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise RconError("connection closed by remote host")
        buf.extend(chunk)
    return bytes(buf)


def split_host_port(address: str) -> tuple[str, int]:
    host, sep, port = address.rpartition(":")
    if not sep or not host or not port:
        raise RconError(f"invalid address '{address}', expected HOST:PORT")
    try:
        return host, int(port)
    except ValueError as exc:
        raise RconError(f"invalid port in address '{address}'") from exc


def parse_timeout(value: str) -> float:
    value = value.strip().lower()
    if value.endswith("ms"):
        return float(value[:-2]) / 1000.0
    if value.endswith("s"):
        return float(value[:-1])
    return float(value)


def parse_yaml_file(path: Path) -> dict[str, Any]:
    try:
        import yaml  # type: ignore
    except ImportError as exc:
        raise RconError(
            "PyYAML is required for config files. Install it with: pip install pyyaml"
        ) from exc

    if not path.exists():
        return {}

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise RconError("config root must be a mapping")
    return data


def resolve_config(args: argparse.Namespace) -> SessionConfig:
    config = SessionConfig(timeout=parse_timeout(args.timeout))

    file_data = parse_yaml_file(Path(args.config))
    env_data = file_data.get(args.env, {}) if isinstance(file_data, dict) else {}
    if env_data and not isinstance(env_data, dict):
        raise RconError(f"environment '{args.env}' must be a mapping")

    config.address = env_data.get("address")
    config.password = env_data.get("password")

    if args.address:
        config.address = args.address
    if args.password:
        config.password = args.password

    if not config.address:
        raise RconError("address is required (use -a/--address or config file)")
    if not config.password:
        raise RconError("password is required (use -p/--password or config file)")

    return config


def run_commands(client: SourceRconClient, commands: list[str], skip_errors: bool) -> int:
    for command in commands:
        try:
            output = client.command(command)
            if output:
                print(output, end="" if output.endswith("\n") else "\n")
        except Exception as exc:  # noqa: BLE001
            print(f"error: {exc}", file=sys.stderr)
            if not skip_errors:
                return 1
    return 0


def run_interactive(client: SourceRconClient, skip_errors: bool) -> int:
    print("Interactive mode. Enter :q to exit.")
    while True:
        try:
            command = input("> ").strip()
        except EOFError:
            return 0
        except KeyboardInterrupt:
            print()
            return 0

        if not command:
            continue
        if command == ":q":
            return 0

        exit_code = run_commands(client, [command], skip_errors)
        if exit_code != 0:
            return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CLI for Source RCON servers (Python)")
    parser.add_argument("commands", nargs="*", help="commands to execute")
    parser.add_argument("-a", "--address", help="server host:port")
    parser.add_argument("-p", "--password", help="server password")
    parser.add_argument("-c", "--config", default="rcon.yaml", help="path to config file")
    parser.add_argument("-e", "--env", default="default", help="config environment name")
    parser.add_argument("-s", "--skip", action="store_true", help="skip errors and continue")
    parser.add_argument(
        "-T",
        "--timeout",
        default="10s",
        help="dial and execute timeout (e.g. 10s, 500ms, 3)",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        config = resolve_config(args)
        with SourceRconClient(config.address, config.password, timeout=config.timeout) as client:
            if args.commands:
                return run_commands(client, args.commands, args.skip)
            return run_interactive(client, args.skip)
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
