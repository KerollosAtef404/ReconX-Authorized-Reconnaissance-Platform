
import json
import shutil
import subprocess

from pathlib import Path
from datetime import datetime, timezone

from core.managers.recon_manager import (
    authorize_target,
    ReconAuthorizationError
)


# --------------------------------------------------
# PROJECT PATHS
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

SCANS_DIR = PROJECT_ROOT / "data" / "scans"

SUBFINDER_FILE = (
    SCANS_DIR / "subfinder_20261220_223522_613335.json"
)


# --------------------------------------------------
# HTTPX EXECUTABLE
# --------------------------------------------------

def find_httpx():
    """Find ProjectDiscovery HTTPX executable."""

    executable = shutil.which("httpx")

    if not executable:
        raise RuntimeError(
            "ProjectDiscovery HTTPX was not found in PATH."
        )

    return executable


# --------------------------------------------------
# LOAD SUBFINDER RESULTS
# --------------------------------------------------

def load_subfinder_targets(file_path=SUBFINDER_FILE):
    """Load discovered subdomains from Subfinder JSON."""

    file_path = Path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"Subfinder result file not found: {file_path}"
        )

    try:
        with file_path.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Could not read Subfinder results: {error}"
        ) from error

    targets = data.get("subdomains")

    if not isinstance(targets, list):
        raise ValueError(
            "Invalid Subfinder file: 'subdomains' list is missing."
        )

    return targets


# --------------------------------------------------
# AUTHORIZE HTTP PROBING
# --------------------------------------------------

def authorize_http_targets(targets, program_name):
    """
    Authorize every target before sending HTTP requests.

    Only targets with explicit HTTP probing permission
    are passed to HTTPX.
    """

    authorized = []
    rejected = []

    seen = set()

    for target in targets:

        try:
            result = authorize_target(
                target=target,
                program_name=program_name,
                operation="http_probe"
            )

            normalized = result["target"]

            if normalized in seen:
                continue

            seen.add(normalized)
            authorized.append(normalized)

        except ReconAuthorizationError as error:

            rejected.append({
                "target": target,
                "reason": str(error)
            })

    return {
        "authorized": authorized,
        "rejected": rejected
    }


# --------------------------------------------------
# PARSE HTTPX JSONL
# --------------------------------------------------

def parse_httpx_output(output):
    """Parse HTTPX JSON Lines output."""

    results = []

    for line in output.splitlines():

        line = line.strip()

        if not line:
            continue

        try:
            item = json.loads(line)

        except json.JSONDecodeError:
            continue

        results.append({
            "url": item.get("url"),
            "input": item.get("input"),
            "host": item.get("host"),
            "status_code": item.get("status_code"),
            "title": item.get("title"),
            "webserver": item.get("webserver"),
            "content_length": item.get("content_length"),
            "ip": item.get("host_ip") or item.get("a"),
            "final_url": item.get("final_url")
        })

    return results


# --------------------------------------------------
# CLASSIFY STATUS CODES
# --------------------------------------------------

def classify_results(results):

    summary = {
        "2xx": [],
        "3xx": [],
        "4xx": [],
        "5xx": [],
        "other": []
    }

    for result in results:

        status = result.get("status_code")

        if isinstance(status, int):

            category = f"{status // 100}xx"

            if category in summary:
                summary[category].append(result)

            else:
                summary["other"].append(result)

        else:
            summary["other"].append(result)

    return {
        category: {
            "count": len(items),
            "results": items
        }
        for category, items in summary.items()
    }


# --------------------------------------------------
# RUN HTTPX
# --------------------------------------------------

def run_httpx(
    targets,
    timeout=1800,
    threads=5,
    rate_limit=5
):
    """Run ProjectDiscovery HTTPX with conservative settings."""

    if not targets:
        raise ValueError(
            "No authorized targets were provided."
        )

    executable = find_httpx()

    command = [
        executable,

        "-silent",
        "-json",

        "-sc",
        "-title",
        "-server",
        "-cl",
        "-ip",

        "-nf",

        "-t", str(threads),
        "-rl", str(rate_limit),

        "-timeout", "10",
        "-retries", "1"
    ]

    target_input = "\n".join(targets) + "\n"

    try:

        process = subprocess.run(
            command,
            input=target_input,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False
        )

    except subprocess.TimeoutExpired as error:

        raise RuntimeError(
            "HTTPX execution timed out."
        ) from error

    if process.returncode != 0:

        raise RuntimeError(
            "HTTPX failed:\n"
            + process.stderr[-3000:]
        )

    return parse_httpx_output(process.stdout)


# --------------------------------------------------
# SAVE RESULTS
# --------------------------------------------------

def save_httpx_result(data):

    SCANS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    output_file = (
        SCANS_DIR / f"httpx_{timestamp}.json"
    )

    with output_file.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            data,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_file


# --------------------------------------------------
# COMPLETE HTTPX DISCOVERY
# --------------------------------------------------

def discover_http_services(
    program_name,
    subfinder_file=SUBFINDER_FILE
):
    """
    Load Subfinder results, authorize targets,
    run HTTPX and save the results.
    """

    print("[1/5] Loading Subfinder results...")

    targets = load_subfinder_targets(
        subfinder_file
    )

    print(f"Discovered targets: {len(targets)}")

    print("[2/5] Checking HTTP probing authorization...")

    authorization = authorize_http_targets(
        targets,
        program_name
    )

    authorized = authorization["authorized"]
    rejected = authorization["rejected"]

    print(f"Authorized targets: {len(authorized)}")
    print(f"Rejected targets: {len(rejected)}")

    if not authorized:

        raise RuntimeError(
            "No targets are authorized for HTTP probing."
        )

    print("[3/5] Running HTTPX...")

    results = run_httpx(
        targets=authorized,
        timeout=1800,
        threads=5,
        rate_limit=5
    )

    print(f"HTTPX responses: {len(results)}")

    print("[4/5] Classifying responses...")

    summary = classify_results(results)

    result_data = {
        "tool": "ProjectDiscovery HTTPX",
        "mode": "authorized_http_https_probing",
        "program": program_name,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),

        "input_count": len(targets),
        "authorized_count": len(authorized),
        "rejected_count": len(rejected),
        "responsive_count": len(results),

        "authorization": {
            "operation": "http_probe",
            "threads": 5,
            "rate_limit_per_second": 5,
            "automatic_redirect_following": False
        },

        "summary": summary,
        "rejected_targets": rejected
    }

    print("[5/5] Saving results...")

    output_file = save_httpx_result(
        result_data
    )

    print("\n========== HTTPX SUMMARY ==========")

    for category, details in summary.items():

        print(
            f"{category}: {details['count']}"
        )

    print("\nSaved:", output_file)

    return result_data


# --------------------------------------------------
# MODULE TEST
# --------------------------------------------------

if __name__ == "__main__":

    print("=== ReconX HTTPX Scanner ===")

    try:

        executable = find_httpx()

        version = subprocess.run(
            [executable, "-version"],
            capture_output=True,
            text=True,
            timeout=15
        )

        print("HTTPX executable:", executable)
        print("HTTPX version:")
        print(version.stdout or version.stderr)

        print("\nHTTPX Scanner module is ready.")
        print("No network scan was started.")

    except Exception as error:

        print("[ERROR]", error)
