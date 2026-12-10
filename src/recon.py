#!/usr/bin/env python3
"""A beginner-friendly, lab-scoped network reconnaissance tool.

Only private, loopback, or link-local IPv4 targets are accepted. Scan only
systems and networks that you own or have explicit permission to assess.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import shutil
import subprocess  # nosec B404 - reviewed: used only for the fixed Nmap command below
import sys
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree as ET


DEFAULT_PORTS = "1-1024"
MAX_PORTS = 1024
ALLOWED = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16")]

class ReconError(Exception):
    """Expected, user-facing scanner error."""


def validate_target(value: str) -> str:
    """Accept one private, loopback, or link-local IPv4 address only."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ReconError(
            "Target must be a valid IPv4 address "
            "(hostnames and CIDRs are not accepted)."
        ) from exc

    if address.version != 4:
        raise ReconError("This beginner version supports IPv4 addresses only.")

    if not any(address in net for net in ALLOWED):
        raise ReconError(
            "For safety, only private, loopback, or link-local "
            "IPv4 targets are allowed."
        )

    return str(address)


def validate_ports(value: str) -> str:
    """Validate a comma-separated list/range of TCP ports."""
    total = 0

    for item in value.split(","):
        item = item.strip()

        if not item:
            raise ReconError("Port list contains an empty item.")

        if "-" in item:
            parts = item.split("-")

            if len(parts) != 2:
                raise ReconError(f"Invalid port range: {item}")

            try:
                start, end = map(int, parts)
            except ValueError as exc:
                raise ReconError(
                    f"Invalid port range: {item}"
                ) from exc

            if start < 1 or end > 65535 or start > end:
                raise ReconError(
                    f"Port range must be between 1 and 65535: {item}"
                )

            total += end - start + 1

        else:
            try:
                port = int(item)
            except ValueError as exc:
                raise ReconError(f"Invalid port: {item}") from exc

            if not 1 <= port <= 65535:
                raise ReconError(
                    f"Port must be between 1 and 65535: {item}"
                )

            total += 1

    if total > MAX_PORTS:
        raise ReconError(
            f"Please scan no more than {MAX_PORTS} ports at a time."
        )

    return value


def parse_nmap_xml(xml_text: str) -> dict:
    """Convert Nmap XML output into a predictable Python structure."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ReconError(
            "Nmap returned XML that could not be parsed."
        ) from exc

    hosts = []

    for host in root.findall("host"):
        status_node = host.find("status")
        status = (
            status_node.get("state", "unknown")
            if status_node is not None
            else "unknown"
        )

        addresses = [
            node.get("addr")
            for node in host.findall("address")
            if node.get("addr")
        ]

        hostname_node = host.find("./hostnames/hostname")
        hostname = (
            hostname_node.get("name")
            if hostname_node is not None
            else None
        )

        ports = []

        for port in host.findall("./ports/port"):
            state_node = port.find("state")

            if (
                state_node is None
                or state_node.get("state") != "open"
            ):
                continue

            service_node = port.find("service")

            ports.append({
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "state": "open",
                "service": (
                    service_node.get("name")
                    if service_node is not None
                    else "unknown"
                ),
                "product": (
                    service_node.get("product")
                    if service_node is not None
                    else None
                ),
                "version": (
                    service_node.get("version")
                    if service_node is not None
                    else None
                ),
            })

        hosts.append({
            "status": status,
            "addresses": addresses,
            "hostname": hostname,
            "open_ports": ports,
        })

    return {"hosts": hosts}


def run_scan(
    target: str,
    ports: str,
    timeout: int = 120,
) -> dict:
    """Run a conservative TCP connect scan with service detection."""
    if shutil.which("nmap") is None:
        raise ReconError(
            "Nmap was not found. Install Nmap and make sure "
            "the 'nmap' command is on your PATH."
        )

    command = [
        "nmap",
        "-sT",
        "-sV",
        "--version-light",
        "-T3",
        "--host-timeout",
        f"{timeout}s",
        "-p",
        ports,
        "-oX",
        "-",
        target,
    ]

    try:
        completed = subprocess.run(  # nosec B603 - validated inputs; no shell
            command,
            capture_output=True,
            text=True,
            timeout=timeout + 15,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ReconError("Nmap scan timed out.") from exc

    if completed.returncode != 0:
        message = (
            completed.stderr.strip()
            or completed.stdout.strip()
            or "Nmap exited with an error."
        )
        raise ReconError(message)

    result = parse_nmap_xml(completed.stdout)

    return {
        "tool": "NetScout",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "ports_requested": ports,
        "scan_type": (
            "TCP connect (-sT) with light service/version "
            "detection (-sV --version-light)"
        ),
        **result,
    }


def render_report(data: dict) -> str:
    """Create a readable text report."""
    lines = [
        "NETSCOUT REPORT",
        "=" * 32,
        f"Target: {data['target']}",
        f"UTC time: {data['timestamp_utc']}",
        f"Requested ports: {data['ports_requested']}",
        f"Method: {data['scan_type']}",
        "",
        "SCOPE & AUTHORISATION",
        "Only scan systems you own or are explicitly authorised to assess.",
        "This tool limits targets to private, loopback, and link-local IPv4 addresses.",
        "",
        "RESULTS",
        "-------",
    ]

    if not data["hosts"]:
        lines.append("No host results were returned.")

    for host in data["hosts"]:
        addresses = ", ".join(host["addresses"]) or "unknown"
        lines.append(f"Host: {addresses} ({host['status']})")

        if host.get("hostname"):
            lines.append(f"Hostname: {host['hostname']}")

        if not host["open_ports"]:
            lines.append("Open TCP ports: none detected")

        for port in host["open_ports"]:
            service = port["service"] or "unknown"
            details = " ".join(
                part
                for part in [
                    port.get("product"),
                    port.get("version"),
                ]
                if part
            )

            lines.append(
                f"  {port['port']}/tcp  {service}  {details}".rstrip()
            )

    lines += [
        "",
        "INTERPRETATION",
        "An open port means a service accepted a TCP connection during this scan.",
        "An open port is not automatically a vulnerability. Verify service purpose,",
        "patch level, configuration, and whether access is required.",
        "",
        "RECOMMENDED NEXT STEPS",
        "1. Confirm each detected service is expected and necessary.",
        "2. Update exposed services and remove services that are not required.",
        "3. Restrict administrative services to trusted systems where possible.",
        "4. Record evidence and retest after remediation.",
    ]

    return "\n".join(lines) + "\n"


def write_csv_report(data: dict, path: Path) -> None:
    """Export open-port results to a CSV file."""
    fieldnames = [
        "target",
        "timestamp_utc",
        "port",
        "protocol",
        "state",
        "service",
        "product",
        "version",
    ]

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for host in data["hosts"]:
            for port in host["open_ports"]:
                writer.writerow({
                    "target": data["target"],
                    "timestamp_utc": data["timestamp_utc"],
                    "port": port["port"],
                    "protocol": port["protocol"],
                    "state": port["state"],
                    "service": port["service"],
                    "product": port["product"],
                    "version": port["version"],
                })


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Scan one authorised private IPv4 lab target using Nmap."
        ),
        epilog=(
            "Use only against systems you own or have explicit permission "
            "to test."
        ),
    )

    parser.add_argument(
        "target",
        help=(
            "One private/loopback/link-local IPv4 address, "
            "e.g. 127.0.0.1"
        ),
    )

    parser.add_argument(
        "--ports",
        default=DEFAULT_PORTS,
        help=(
            f"TCP ports/ranges (default: {DEFAULT_PORTS}; "
            f"max {MAX_PORTS} ports)"
        ),
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Nmap host timeout in seconds (default: 120)",
    )

    parser.add_argument(
        "--output",
        default="reports",
        help="Output directory (default: reports)",
    )

    args = parser.parse_args(argv)

    try:
        target = validate_target(args.target)
        ports = validate_ports(args.ports)

        if not 10 <= args.timeout <= 600:
            raise ReconError(
                "Timeout must be between 10 and 600 seconds."
            )

        data = run_scan(target, ports, args.timeout)

        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        base = output_dir / f"scan-{target}-{stamp}"

        json_path = Path(f"{base}.json")
        txt_path = Path(f"{base}.txt")
        csv_path = Path(f"{base}.csv")

        json_path.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8",
        )

        txt_path.write_text(
            render_report(data),
            encoding="utf-8",
        )

        write_csv_report(data, csv_path)

        print(render_report(data))
        print(f"Saved JSON: {json_path}")
        print(f"Saved CSV: {csv_path}")
        print(f"Saved report: {txt_path}")

        return 0

    except ReconError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
