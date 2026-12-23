
import json
import shutil
import subprocess
import ipaddress
import xml.etree.ElementTree as ET

from pathlib import Path
from datetime import datetime, timezone

from core.managers.recon_manager import (
    authorize_target,
    ReconAuthorizationError
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


# --------------------------------------------------
# NMAP EXECUTABLE
# --------------------------------------------------

def find_nmap():
    nmap_path = shutil.which("nmap")

    if not nmap_path:
        raise RuntimeError(
            "Nmap was not found. Make sure it is installed and in PATH."
        )

    return nmap_path


# --------------------------------------------------
# TARGET VALIDATION
# --------------------------------------------------

def validate_nmap_target(target):
    """
    Accept only an explicitly authorized IPv4 address.

    A domain being in scope does NOT automatically authorize
    scanning the IP address returned by DNS.
    """

    try:
        address = ipaddress.ip_address(str(target).strip())

    except ValueError:
        raise RuntimeError(
            "Nmap requires an explicit IPv4 address listed in the program scope."
        )

    if address.version != 4:
        raise RuntimeError(
            "Only IPv4 targets are currently supported."
        )

    return str(address)


# --------------------------------------------------
# AUTHORIZATION
# --------------------------------------------------

def authorize_nmap_target(
    target,
    program_name,
    operation="active",
    requested_ports=None
):
    """
    Validate the IPv4 target and check the requested permission.

    Supported operations:
        active
        host_discovery
    """

    validated_target = validate_nmap_target(target)

    if operation not in ("active", "host_discovery"):
        raise RuntimeError(
            "Unsupported Nmap operation."
        )

    try:
        authorization = authorize_target(
            target=validated_target,
            program_name=program_name,
            operation=operation,
            requested_ports=requested_ports
        )

    except ReconAuthorizationError as error:
        raise RuntimeError(str(error)) from error

    if not authorization.get("authorized"):
        reason = authorization.get(
            "reason",
            "Target is not authorized."
        )
        raise RuntimeError(reason)

    return authorization


# --------------------------------------------------
# XML PARSER
# --------------------------------------------------

def parse_nmap_xml(xml_output):

    try:
        root = ET.fromstring(xml_output)

    except ET.ParseError as error:
        raise RuntimeError(
            "Could not parse Nmap XML output."
        ) from error

    hosts = []

    for host in root.findall("host"):

        status_element = host.find("status")

        if status_element is None:
            continue

        addresses = {}

        for address in host.findall("address"):
            address_type = address.get("addrtype")
            address_value = address.get("addr")

            if address_type and address_value:
                addresses[address_type] = address_value

        hostname_element = host.find("hostnames/hostname")

        hostname = (
            hostname_element.get("name", "")
            if hostname_element is not None
            else ""
        )

        ports = []

        for port in host.findall("ports/port"):

            state_element = port.find("state")
            service_element = port.find("service")

            state = (
                state_element.get("state", "unknown")
                if state_element is not None
                else "unknown"
            )

            service = {}

            if service_element is not None:
                service = {
                    "name": service_element.get("name", ""),
                    "product": service_element.get("product", ""),
                    "version": service_element.get("version", ""),
                    "extra_info": service_element.get("extrainfo", "")
                }

            ports.append({
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", ""),
                "state": state,
                "service": service
            })

        hosts.append({
            "status": status_element.get("state", "unknown"),
            "ip": addresses.get("ipv4", ""),
            "mac": addresses.get("mac", ""),
            "hostname": hostname,
            "ports": ports
        })

    return hosts


# --------------------------------------------------
# NMAP EXECUTION
# --------------------------------------------------

def run_nmap(command, timeout=120):

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "Nmap scan timed out."
        ) from error

    except FileNotFoundError as error:
        raise RuntimeError(
            "Nmap executable was not found."
        ) from error

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Nmap scan failed."
        )

    return parse_nmap_xml(result.stdout)


# --------------------------------------------------
# PORT VALIDATION
# --------------------------------------------------

def validate_ports(ports):

    if not isinstance(ports, str):
        raise RuntimeError(
            "Ports must be comma-separated, e.g. 22,80,443."
        )

    try:
        requested_ports = []

        for item in ports.split(","):
            item = item.strip()

            if not item:
                raise ValueError

            port = int(item)

            if not 1 <= port <= 65535:
                raise ValueError

            requested_ports.append(port)

        if not requested_ports:
            raise ValueError

        if len(set(requested_ports)) != len(requested_ports):
            raise ValueError

    except ValueError as error:
        raise RuntimeError(
            "Invalid ports. Use unique comma-separated values, e.g. 22,80,443."
        ) from error

    return requested_ports


# --------------------------------------------------
# HOST DISCOVERY
# --------------------------------------------------

def discover_hosts(target, program_name, timeout=120):
    """
    Active host discovery.

    Requires the separate host_discovery permission.
    A zero-host result does not prove the target is offline.
    """

    validated_target = validate_nmap_target(target)

    # Host discovery must use its own permission.
    authorization = authorize_nmap_target(
        target=validated_target,
        program_name=program_name,
        operation="host_discovery"
    )

    nmap_path = find_nmap()

    command = [
        nmap_path,
        "-sn",
        "-n",
        "-oX",
        "-",
        validated_target
    ]

    hosts = run_nmap(command, timeout)

    return {
        "mode": "host_discovery",
        "target": validated_target,
        "program": program_name,
        "authorization": authorization,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hosts_found": len(hosts),
        "discovery_success": len(hosts) > 0,
        "warning": (
            None if hosts else
            "No hosts discovered. This does not prove the target is offline."
        ),
        "hosts": hosts
    }


# --------------------------------------------------
# DIRECT PORT SCAN
# --------------------------------------------------

def scan_ports(
    target,
    program_name,
    ports="80,443",
    timeout=120
):
    """
    Direct TCP connect scan.

    Requires active_scanning permission and explicit
    authorization for every requested port.
    """

    validated_target = validate_nmap_target(target)
    requested_ports = validate_ports(ports)

    # Authorization must succeed before Nmap is started.
    authorization = authorize_nmap_target(
        target=validated_target,
        program_name=program_name,
        operation="active",
        requested_ports=requested_ports
    )

    nmap_path = find_nmap()

    command = [
        nmap_path,
        "-Pn",
        "-n",
        "-sT",
        "-p",
        ",".join(map(str, requested_ports)),
        "-oX",
        "-",
        validated_target
    ]

    hosts = run_nmap(command, timeout)

    return {
        "mode": "direct_port_scan",
        "target": validated_target,
        "program": program_name,
        "authorization": authorization,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ports_requested": requested_ports,
        "hosts_found": len(hosts),
        "hosts": hosts
    }


# --------------------------------------------------
# SAVE JSON RESULTS
# --------------------------------------------------

def save_scan_result(data):

    SCANS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = f"nmap_{timestamp}.json"
    output_path = SCANS_DIR / filename

    with open(output_path, "w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_path


# --------------------------------------------------
# MODULE TEST
# --------------------------------------------------

if __name__ == "__main__":

    try:
        version = subprocess.run(
            [find_nmap(), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True
        )

        print(version.stdout.splitlines()[0])
        print("\nNmap Scanner module is ready.")
        print("Scope validation: Recon Manager")
        print("Host discovery permission: Separate")
        print("Port scan permission: Explicit authorized ports")
        print("Legacy scope.json: Not used")

    except (RuntimeError, subprocess.SubprocessError) as error:
        print(f"[ERROR] {error}")
