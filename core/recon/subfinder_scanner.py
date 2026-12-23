
import json
import shutil
import subprocess

from pathlib import Path
from datetime import datetime, timezone

from core.managers.target_manager import (
    normalize_target,
    get_target_type
)

from core.managers.recon_manager import (
    authorize_target,
    filter_in_scope_targets,
    ReconAuthorizationError
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCANS_DIR = PROJECT_ROOT / "data" / "scans"


# --------------------------------------------------
# SUBFINDER EXECUTABLE
# --------------------------------------------------

def find_subfinder():

    subfinder_path = shutil.which("subfinder")

    if not subfinder_path:
        raise RuntimeError(
            "Subfinder was not found. Make sure it is installed and in PATH."
        )

    return subfinder_path


# --------------------------------------------------
# DOMAIN VALIDATION
# --------------------------------------------------

def validate_domain(domain):

    try:
        validated_domain = normalize_target(domain)

    except Exception as error:
        raise RuntimeError(
            f"Invalid domain: {error}"
        ) from error

    if get_target_type(validated_domain) != "domain":
        raise RuntimeError(
            "Subfinder requires a domain name, not an IP address."
        )

    return validated_domain


# --------------------------------------------------
# PASSIVE AUTHORIZATION
# --------------------------------------------------

def authorize_subfinder_target(domain, program_name):

    validated_domain = validate_domain(domain)

    try:
        authorization = authorize_target(
            target=validated_domain,
            program_name=program_name,
            operation="passive"
        )

    except ReconAuthorizationError as error:
        raise RuntimeError(str(error)) from error

    if not authorization.get("authorized"):
        raise RuntimeError(
            authorization.get(
                "reason",
                "Domain is not authorized."
            )
        )

    return authorization


# --------------------------------------------------
# SUBFINDER EXECUTION
# --------------------------------------------------

def run_subfinder(domain, timeout=180):

    subfinder_path = find_subfinder()

    command = [
        subfinder_path,
        "-d",
        domain,
        "-json",
        "-silent"
    ]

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
            "Subfinder execution timed out."
        ) from error

    except FileNotFoundError as error:
        raise RuntimeError(
            "Subfinder executable was not found."
        ) from error

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Subfinder execution failed."
        )

    discovered_hosts = []

    for line in result.stdout.splitlines():

        line = line.strip()

        if not line:
            continue

        try:
            entry = json.loads(line)

        except json.JSONDecodeError:
            raise RuntimeError(
                "Subfinder returned invalid JSON output."
            )

        if not isinstance(entry, dict):
            continue

        host = entry.get("host")

        if isinstance(host, str) and host.strip():
            discovered_hosts.append(host.strip())

    return discovered_hosts


# --------------------------------------------------
# SUBDOMAIN ENUMERATION
# --------------------------------------------------

def discover_subdomains(domain, program_name, timeout=180):
    """
    Perform passive subdomain enumeration.

    The root domain must be explicitly authorized.
    Discovered targets are filtered through Recon Manager.
    """

    validated_domain = validate_domain(domain)

    # Authorization happens before Subfinder starts.
    authorization = authorize_subfinder_target(
        validated_domain,
        program_name
    )

    discovered_hosts = run_subfinder(
        validated_domain,
        timeout
    )

    # Apply the program scope to every discovered hostname.
    filtered_results = filter_in_scope_targets(
        discovered_hosts,
        program_name
    )

    return {
        "mode": "passive_subdomain_enumeration",
        "domain": validated_domain,
        "program": program_name,
        "authorization": authorization,
        "timestamp": datetime.now(timezone.utc).isoformat(),

        "discovered_count": len(discovered_hosts),

        "in_scope_count": len(filtered_results["in_scope"]),
        "out_of_scope_count": len(filtered_results["out_of_scope"]),

        "subdomains": filtered_results["in_scope"],
        "excluded_targets": filtered_results["out_of_scope"]
    }


# --------------------------------------------------
# SAVE JSON RESULTS
# --------------------------------------------------

def save_subfinder_result(data):

    SCANS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = f"subfinder_{timestamp}.json"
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
            [find_subfinder(), "-version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True
        )

        print(version.stdout.strip() or version.stderr.strip())

        print("\nSubfinder Scanner module is ready.")
        print("Authorization: Recon Manager")
        print("Enumeration: Passive")
        print("Scope filtering: Enabled")
        print("Duplicate removal: Enabled")
        print("Output: JSON")

    except (RuntimeError, subprocess.SubprocessError) as error:

        print(f"[ERROR] {error}")
