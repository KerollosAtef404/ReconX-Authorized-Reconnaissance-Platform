
import json
import socket
import subprocess
import shutil

from pathlib import Path
from datetime import datetime, timezone
from core.managers.recon_manager import (
    authorize_target,
    ReconAuthorizationError
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


class DNSDiscoveryError(Exception):
    """Raised when DNS discovery fails."""
    pass


def check_domain(domain):
    """Validate a domain before DNS lookup."""

    if not isinstance(domain, str) or not domain.strip():
        raise DNSDiscoveryError("Domain cannot be empty.")

    domain = domain.strip().lower().rstrip(".")

    if "/" in domain or "://" in domain or any(c.isspace() for c in domain):
        raise DNSDiscoveryError("Enter a hostname, not a URL or path.")

    return domain


def run_nslookup(domain, record_type):
    """Run nslookup and return its output."""

    if not shutil.which("nslookup"):
        return {
            "success": False,
            "output": "",
            "error": "nslookup was not found."
        }

    try:
        result = subprocess.run(
            ["nslookup", f"-type={record_type}", domain],
            capture_output=True,
            text=True,
            timeout=15
        )

        output = result.stdout.strip()

        if result.stderr.strip():
            output += "\n" + result.stderr.strip()

        return {
            "success": result.returncode == 0,
            "output": output,
            "error": None if result.returncode == 0 else "DNS lookup failed."
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "output": "",
            "error": "DNS lookup timed out."
        }

    except OSError as error:
        return {
            "success": False,
            "output": "",
            "error": str(error)
        }


def resolve_addresses(domain):
    """Resolve IPv4 and IPv6 addresses using the system resolver."""

    results = {
        "A": [],
        "AAAA": [],
        "error": None
    }

    try:
        records = socket.getaddrinfo(
            domain,
            None,
            proto=socket.IPPROTO_TCP
        )

        for record in records:
            family = record[0]
            address = record[4][0]

            if family == socket.AF_INET:
                if address not in results["A"]:
                    results["A"].append(address)

            elif family == socket.AF_INET6:
                if address not in results["AAAA"]:
                    results["AAAA"].append(address)

    except socket.gaierror as error:
        results["error"] = str(error)

    return results


def discover_dns(domain):
    """
    Collect DNS information.

    This function only performs DNS lookups.
    It does not scan ports or test discovered IPs.
    """

    domain = check_domain(domain)

    record_types = ["NS", "MX", "CNAME", "TXT"]

    results = {
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "addresses": resolve_addresses(domain),
        "records": {},
        "disclaimer": (
            "DNS-resolved IP addresses are informational only. "
            "They are not automatically authorized scan targets."
        )
    }

    for record_type in record_types:

        lookup = run_nslookup(domain, record_type)

        results["records"][record_type] = {
            "success": lookup["success"],
            "output": lookup["output"],
            "error": lookup["error"]
        }

    return results


def save_dns_result(results):
    """Save DNS results to a JSON file."""

    SCANS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    output_file = SCANS_DIR / f"dns_{timestamp}.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(
            results,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_file


def print_dns_result(results):

    print("\n=== DNS Discovery Results ===")

    print(f"Domain: {results['domain']}")

    print("\n--- A Records ---")
    for address in results["addresses"]["A"]:
        print(" ", address)

    print("\n--- AAAA Records ---")
    for address in results["addresses"]["AAAA"]:
        print(" ", address)

    for record_type, details in results["records"].items():

        print(f"\n--- {record_type} Records ---")

        if details["success"]:
            print(details["output"])
        else:
            print("[FAILED]", details["error"])

    print("\n", results["disclaimer"])



def authorized_dns_discovery(domain, program_name):
    """
    Run DNS discovery only after scope authorization.
    """

    authorization = authorize_target(
        target=domain,
        program_name=program_name,
        operation="passive"
    )

    if not authorization["authorized"]:
        raise ReconAuthorizationError(
            "DNS discovery was not authorized."
        )

    results = discover_dns(authorization["target"])

    results["authorization"] = authorization

    return results



if __name__ == "__main__":

    from core.managers.recon_manager import authorize_target
    from core.managers.recon_manager import ReconAuthorizationError

    print("=== ReconX DNS Discovery Test ===")

    # This is a demonstration target, not permission to scan it.
    target = "example.com"

    # DNS discovery is allowed only after checking the selected
    # program scope. Create a test scope separately if needed.
    print(
        "\nDNS Discovery module loaded successfully. "
        "Use discover_dns(domain) after authorization."
    )
