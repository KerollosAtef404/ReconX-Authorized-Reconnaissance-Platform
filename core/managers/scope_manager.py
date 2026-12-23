
import json
import ipaddress

from pathlib import Path
from datetime import datetime, timezone

from core.managers.target_manager import (
    normalize_target,
    get_target_type,
    TargetValidationError
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCOPES_DIR = PROJECT_ROOT / "data" / "scopes"


# --------------------------------------------------
# SCOPE ERRORS
# --------------------------------------------------

class ScopeError(Exception):
    """Raised when scope configuration is invalid."""
    pass


# --------------------------------------------------
# SCOPE DIRECTORY
# --------------------------------------------------

def ensure_scope_directory():
    SCOPES_DIR.mkdir(parents=True, exist_ok=True)


def get_scope_file(program_name):
    if not isinstance(program_name, str):
        raise ScopeError("Program name must be text.")

    name = program_name.strip()

    if not name:
        raise ScopeError("Program name cannot be empty.")

    safe_name = "".join(
        char for char in name
        if char.isalnum() or char in ("-", "_")
    )

    if not safe_name:
        raise ScopeError("Invalid program name.")

    return SCOPES_DIR / f"{safe_name.lower()}.json"


# --------------------------------------------------
# SCOPE ENTRY NORMALIZATION
# --------------------------------------------------

def normalize_scope_entry(value):
    """
    Normalize a domain, IP address, or IP network.
    """

    if not isinstance(value, str):
        raise ScopeError("Scope entries must be text.")

    value = value.strip()

    if not value:
        raise ScopeError("Scope entry cannot be empty.")

    if "/" in value:
        try:
            network = ipaddress.ip_network(
                value,
                strict=False
            )
            return str(network)

        except ValueError:
            raise ScopeError(f"Invalid IP network: {value}")

    try:
        return normalize_target(value)

    except TargetValidationError as error:
        raise ScopeError(
            f"Invalid scope entry '{value}': {error}"
        )


# --------------------------------------------------
# CREATE SCOPE
# --------------------------------------------------

def create_scope(
    program_name,
    allowed_targets,
    excluded_targets=None,
    wildcard_targets=None,
    active_scanning=False,
    allowed_ports=None,
    host_discovery=False,
    http_probing=False
):

    if not isinstance(program_name, str) or not program_name.strip():
        raise ScopeError("Program name cannot be empty.")

    if not isinstance(allowed_targets, list) or not allowed_targets:
        raise ScopeError("At least one allowed target is required.")

    if not isinstance(active_scanning, bool):
        raise ScopeError("active_scanning must be True or False.")

    if not isinstance(host_discovery, bool):
        raise ScopeError("host_discovery must be True or False.")

    if not isinstance(http_probing, bool):
        raise ScopeError("http_probing must be True or False.")

    excluded_targets = excluded_targets or []
    wildcard_targets = wildcard_targets or []
    allowed_ports = allowed_ports or []

    if not isinstance(excluded_targets, list):
        raise ScopeError("excluded_targets must be a list.")

    if not isinstance(wildcard_targets, list):
        raise ScopeError("wildcard_targets must be a list.")

    if not isinstance(allowed_ports, list):
        raise ScopeError("allowed_ports must be a list.")

    normalized_allowed = []
    normalized_excluded = []
    normalized_wildcards = []

    # Allowed targets
    for target in allowed_targets:
        normalized = normalize_scope_entry(target)

        if normalized not in normalized_allowed:
            normalized_allowed.append(normalized)

    # Excluded targets
    for target in excluded_targets:
        normalized = normalize_scope_entry(target)

        if normalized not in normalized_excluded:
            normalized_excluded.append(normalized)

    # Wildcard targets
    for target in wildcard_targets:

        if not isinstance(target, str):
            raise ScopeError("Wildcard target must be text.")

        wildcard = target.strip().lower()

        if not wildcard.startswith("*."):
            raise ScopeError(
                f"Invalid wildcard '{target}'. "
                "Use *.example.com format."
            )

        try:
            base_domain = normalize_target(wildcard[2:])

        except TargetValidationError as error:
            raise ScopeError(
                f"Invalid wildcard '{target}': {error}"
            )

        if get_target_type(base_domain) != "domain":
            raise ScopeError(
                "Wildcard entries must use domain names."
            )

        normalized_wildcard = f"*.{base_domain}"

        if normalized_wildcard not in normalized_wildcards:
            normalized_wildcards.append(normalized_wildcard)

    # Validate allowed ports
    validated_ports = []

    for port in allowed_ports:

        if isinstance(port, bool) or not isinstance(port, int):
            raise ScopeError("Ports must be integers.")

        if not 1 <= port <= 65535:
            raise ScopeError(f"Invalid port: {port}")

        if port not in validated_ports:
            validated_ports.append(port)

    # Scope configuration
    scope_data = {
        "program_name": program_name.strip(),
        "created_at": datetime.now(timezone.utc).isoformat(),

        "allowed_targets": normalized_allowed,
        "excluded_targets": normalized_excluded,
        "wildcard_targets": normalized_wildcards,

        "permissions": {
            "active_scanning": active_scanning,
            "host_discovery": host_discovery,
            "http_probing": http_probing,
            "allowed_ports": sorted(validated_ports)
        }
    }

    ensure_scope_directory()

    scope_file = get_scope_file(program_name)

    if scope_file.exists():
        raise ScopeError(
            "A scope file with this program name already exists."
        )

    with scope_file.open("w", encoding="utf-8") as file:
        json.dump(
            scope_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    return scope_file


# --------------------------------------------------
# LOAD SCOPE
# --------------------------------------------------

def load_scope(program_name):

    scope_file = get_scope_file(program_name)

    if not scope_file.exists():
        raise ScopeError(
            f"Scope for program '{program_name}' was not found."
        )

    try:
        with scope_file.open("r", encoding="utf-8") as file:
            scope_data = json.load(file)

    except (OSError, json.JSONDecodeError) as error:
        raise ScopeError(
            f"Could not read scope file: {error}"
        )

    required_fields = [
        "program_name",
        "allowed_targets",
        "excluded_targets",
        "wildcard_targets",
        "permissions"
    ]

    for field in required_fields:
        if field not in scope_data:
            raise ScopeError(f"Missing scope field: {field}")

    if not isinstance(scope_data["permissions"], dict):
        raise ScopeError("Invalid permissions configuration.")

    return scope_data


# --------------------------------------------------
# IP SCOPE VALIDATION
# --------------------------------------------------

def is_ip_in_scope(target, allowed_targets):

    try:
        target_ip = ipaddress.ip_address(target)

    except ValueError:
        return False

    for entry in allowed_targets:
        try:
            network = ipaddress.ip_network(
                entry,
                strict=False
            )

            if target_ip in network:
                return True

        except ValueError:
            continue

    return False


# --------------------------------------------------
# DOMAIN SCOPE VALIDATION
# --------------------------------------------------

def is_domain_in_scope(
    target,
    allowed_targets,
    wildcard_targets
):

    target = target.lower().rstrip(".")

    if target in allowed_targets:
        return True

    for wildcard in wildcard_targets:
        base_domain = wildcard[2:]

        # Wildcard covers subdomains, not the base domain.
        if target.endswith("." + base_domain):
            return True

    return False


# --------------------------------------------------
# EXCLUDED TARGET VALIDATION
# --------------------------------------------------

def is_target_excluded(target, excluded_targets):

    target = target.lower().rstrip(".")

    for excluded in excluded_targets:

        excluded = excluded.lower().rstrip(".")

        if target == excluded:
            return True

        try:
            network = ipaddress.ip_network(
                excluded,
                strict=False
            )

            address = ipaddress.ip_address(target)

            if address in network:
                return True

        except ValueError:
            pass

    return False


# --------------------------------------------------
# CHECK TARGET SCOPE
# --------------------------------------------------

def check_target_scope(target, scope_data):

    try:
        normalized = normalize_target(target)

    except TargetValidationError as error:
        return {
            "in_scope": False,
            "target": target,
            "target_type": "unknown",
            "reason": f"Invalid target: {error}"
        }

    target_type = get_target_type(normalized)

    allowed = scope_data.get("allowed_targets", [])
    excluded = scope_data.get("excluded_targets", [])
    wildcards = scope_data.get("wildcard_targets", [])

    # Exclusions take priority.
    if is_target_excluded(normalized, excluded):
        return {
            "in_scope": False,
            "target": normalized,
            "target_type": target_type,
            "reason": "Target is explicitly excluded."
        }

    if target_type == "ip":
        in_scope = is_ip_in_scope(
            normalized,
            allowed
        )

    else:
        in_scope = is_domain_in_scope(
            normalized,
            allowed,
            wildcards
        )

    if in_scope:
        reason = "Target is explicitly authorized by the program scope."
    else:
        reason = "Target is not listed in the authorized scope."

    return {
        "in_scope": in_scope,
        "target": normalized,
        "target_type": target_type,
        "reason": reason
    }


# --------------------------------------------------
# ACTIVE PORT SCAN PERMISSION
# --------------------------------------------------

def can_run_active_scan(
    target,
    scope_data,
    requested_ports=None
):

    result = check_target_scope(target, scope_data)

    if not result["in_scope"]:
        return {
            "allowed": False,
            "reason": result["reason"]
        }

    permissions = scope_data.get("permissions", {})

    if permissions.get("active_scanning") is not True:
        return {
            "allowed": False,
            "reason": "Active scanning is not authorized."
        }

    if not isinstance(requested_ports, list) or not requested_ports:
        return {
            "allowed": False,
            "reason": "An explicit list of requested ports is required."
        }

    allowed_ports = permissions.get("allowed_ports", [])

    for port in requested_ports:

        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            return {
                "allowed": False,
                "reason": f"Invalid requested port: {port}"
            }

        if port not in allowed_ports:
            return {
                "allowed": False,
                "reason": f"Port {port} is not authorized."
            }

    return {
        "allowed": True,
        "reason": "Active port scanning is authorized for this target and port set."
    }


# --------------------------------------------------
# HOST DISCOVERY PERMISSION
# --------------------------------------------------

def can_run_host_discovery(target, scope_data):
    """
    Check whether active host discovery is explicitly authorized.
    """

    result = check_target_scope(target, scope_data)

    if not result["in_scope"]:
        return {
            "allowed": False,
            "reason": result["reason"]
        }

    permissions = scope_data.get("permissions", {})

    if permissions.get("active_scanning") is not True:
        return {
            "allowed": False,
            "reason": "Active scanning is not authorized."
        }

    if permissions.get("host_discovery") is not True:
        return {
            "allowed": False,
            "reason": "Host discovery is not explicitly authorized."
        }

    return {
        "allowed": True,
        "reason": "Host discovery is authorized for this target."
    }


# --------------------------------------------------
# HTTP / HTTPS PROBING PERMISSION
# --------------------------------------------------

def can_run_http_probe(target, scope_data):
    """
    Check whether HTTP/HTTPS probing is explicitly authorized.
    This permission is independent from Nmap active scanning.
    """

    result = check_target_scope(target, scope_data)

    if not result["in_scope"]:
        return {
            "allowed": False,
            "reason": result["reason"]
        }

    permissions = scope_data.get("permissions", {})

    if permissions.get("http_probing") is not True:
        return {
            "allowed": False,
            "reason": "HTTP/HTTPS probing is not explicitly authorized."
        }

    return {
        "allowed": True,
        "reason": "HTTP/HTTPS probing is authorized for this target."
    }


# --------------------------------------------------
# MODULE TEST
# --------------------------------------------------

if __name__ == "__main__":

    print("=== ReconX Scope Manager Test ===")

    test_name = (
        "ReconX_Test_"
        + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    )

    test_file = None

    try:
        test_file = create_scope(
            program_name=test_name,

            allowed_targets=[
                "example.com",
                "192.168.1.0/24"
            ],

            excluded_targets=[
                "admin.example.com",
                "192.168.1.50"
            ],

            wildcard_targets=[
                "*.example.com"
            ],

            active_scanning=True,
            allowed_ports=[80, 443],
            host_discovery=True,
            http_probing=True
        )

        print(f"\nScope created: {test_file}")

        scope = load_scope(test_name)

        print("\n=== Scope Validation ===")

        test_targets = [
            "example.com",
            "shop.example.com",
            "admin.example.com",
            "outside.com",
            "192.168.1.10",
            "192.168.1.50",
            "192.168.2.10"
        ]

        for target in test_targets:
            result = check_target_scope(target, scope)

            status = (
                "IN SCOPE"
                if result["in_scope"]
                else "OUT OF SCOPE"
            )

            print(
                f"[{status}] {result['target']} "
                f"-> {result['reason']}"
            )

        print("\n=== HTTP Probe Permission ===")

        print(
            can_run_http_probe(
                "shop.example.com",
                scope
            )
        )

        print("\n=== Active Port Scan Permission ===")

        print(
            can_run_active_scan(
                "shop.example.com",
                scope,
                requested_ports=[80, 443]
            )
        )

        print("\n=== Host Discovery Permission ===")

        print(
            can_run_host_discovery(
                "192.168.1.2",
                scope
            )
        )

        print("\n=== Tests Completed ===")

    except (ScopeError, OSError) as error:
        print(f"[ERROR] {error}")

    finally:
        if test_file and test_file.exists():
            test_file.unlink()
            print("\nTemporary test scope removed.")
