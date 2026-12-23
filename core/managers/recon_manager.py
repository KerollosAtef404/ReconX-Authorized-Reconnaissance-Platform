
from core.managers.target_manager import (
    normalize_target,
    get_target_type,
    TargetValidationError
)

from core.managers.scope_manager import (
    load_scope,
    check_target_scope,
    can_run_active_scan,
    can_run_host_discovery,
    can_run_http_probe,
    ScopeError
)


# --------------------------------------------------
# AUTHORIZATION ERROR
# --------------------------------------------------

class ReconAuthorizationError(Exception):
    """Raised when a reconnaissance operation is not authorized."""
    pass


# --------------------------------------------------
# TARGET AUTHORIZATION
# --------------------------------------------------

def authorize_target(
    target,
    program_name,
    operation="passive",
    requested_ports=None
):
    """
    Authorize a target before reconnaissance.

    Operations:
        passive:
            Scope validation only.

        active:
            Requires active scanning permission
            and explicitly authorized ports.

        host_discovery:
            Requires explicit host discovery permission.

        http_probe:
            Requires explicit HTTP/HTTPS probing permission.

    This function does not execute any scanning tool.
    """

    allowed_operations = (
        "passive",
        "active",
        "host_discovery",
        "http_probe"
    )

    if operation not in allowed_operations:
        raise ReconAuthorizationError(
            "Operation must be 'passive', 'active', "
            "'host_discovery', or 'http_probe'."
        )

    # Normalize target
    try:
        normalized = normalize_target(target)

    except TargetValidationError as error:
        raise ReconAuthorizationError(
            f"Invalid target: {error}"
        ) from error

    # Load program scope
    try:
        scope = load_scope(program_name)

    except ScopeError as error:
        raise ReconAuthorizationError(
            str(error)
        ) from error

    # Check target scope
    scope_result = check_target_scope(
        normalized,
        scope
    )

    if not scope_result["in_scope"]:
        raise ReconAuthorizationError(
            scope_result["reason"]
        )

    # Active port scanning authorization
    if operation == "active":

        if not isinstance(requested_ports, list) or not requested_ports:
            raise ReconAuthorizationError(
                "Active scanning requires an explicit "
                "list of authorized ports."
            )

        permission = can_run_active_scan(
            normalized,
            scope,
            requested_ports
        )

        if not permission["allowed"]:
            raise ReconAuthorizationError(
                permission["reason"]
            )

    # Host discovery authorization
    elif operation == "host_discovery":

        permission = can_run_host_discovery(
            normalized,
            scope
        )

        if not permission["allowed"]:
            raise ReconAuthorizationError(
                permission["reason"]
            )

    # HTTP / HTTPS probing authorization
    elif operation == "http_probe":

        permission = can_run_http_probe(
            normalized,
            scope
        )

        if not permission["allowed"]:
            raise ReconAuthorizationError(
                permission["reason"]
            )

    # Successful authorization
    return {
        "authorized": True,
        "target": normalized,
        "target_type": get_target_type(normalized),
        "program": scope["program_name"],
        "operation": operation,
        "reason": "Target passed all authorization checks."
    }


# --------------------------------------------------
# FILTER IN-SCOPE TARGETS
# --------------------------------------------------

def filter_in_scope_targets(targets, program_name):
    """
    Filter discovered targets against the selected program scope.

    Returns:
        {
            "in_scope": [...],
            "out_of_scope": [...]
        }
    """

    if not isinstance(targets, list):
        raise ValueError("Targets must be provided as a list.")

    try:
        scope = load_scope(program_name)

    except ScopeError as error:
        raise ReconAuthorizationError(
            str(error)
        ) from error

    accepted = []
    rejected = []

    seen = set()

    for target in targets:

        # Normalize discovered target
        try:
            normalized = normalize_target(target)

        except TargetValidationError as error:
            rejected.append({
                "target": target,
                "reason": f"Invalid target: {error}"
            })
            continue

        # Remove duplicates
        if normalized in seen:
            continue

        seen.add(normalized)

        # Check scope
        result = check_target_scope(
            normalized,
            scope
        )

        if result["in_scope"]:
            accepted.append(normalized)

        else:
            rejected.append({
                "target": normalized,
                "reason": result["reason"]
            })

    return {
        "in_scope": accepted,
        "out_of_scope": rejected
    }


# --------------------------------------------------
# MODULE TEST
# --------------------------------------------------

if __name__ == "__main__":

    from core.managers.scope_manager import create_scope
    from datetime import datetime

    print("=== ReconX Authorization Manager Test ===")

    test_name = (
        "Recon_Manager_Test_"
        + datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    )

    test_file = None

    try:
        # Create temporary test scope
        test_file = create_scope(
            program_name=test_name,

            allowed_targets=[
                "example.com",
                "192.168.1.0/24"
            ],

            excluded_targets=[
                "admin.example.com"
            ],

            wildcard_targets=[
                "*.example.com"
            ],

            active_scanning=True,
            host_discovery=True,
            allowed_ports=[80, 443],
            http_probing=True
        )

        # Passive authorization
        print("\n=== Passive Authorization ===")

        result = authorize_target(
            target="shop.example.com",
            program_name=test_name,
            operation="passive"
        )

        print("[PASS]", result)

        # Active port scan authorization
        print("\n=== Active Port Scan Authorization ===")

        result = authorize_target(
            target="shop.example.com",
            program_name=test_name,
            operation="active",
            requested_ports=[80, 443]
        )

        print("[PASS]", result)

        # Unauthorized port test
        print("\n=== Unauthorized Port Test ===")

        try:
            authorize_target(
                target="shop.example.com",
                program_name=test_name,
                operation="active",
                requested_ports=[80, 8080]
            )

            print("[FAIL] Unauthorized ports were accepted.")

        except ReconAuthorizationError as error:
            print("[BLOCKED]", error)

        # Host discovery authorization
        print("\n=== Host Discovery Authorization ===")

        result = authorize_target(
            target="192.168.1.2",
            program_name=test_name,
            operation="host_discovery"
        )

        print("[PASS]", result)

        # HTTP probe authorization
        print("\n=== HTTP Probe Authorization ===")

        result = authorize_target(
            target="shop.example.com",
            program_name=test_name,
            operation="http_probe"
        )

        print("[PASS]", result)

        # Out of scope test
        print("\n=== Out of Scope Test ===")

        try:
            authorize_target(
                target="outside.com",
                program_name=test_name,
                operation="passive"
            )

            print("[FAIL] Out-of-scope target was accepted.")

        except ReconAuthorizationError as error:
            print("[BLOCKED]", error)

        # Excluded target test
        print("\n=== Excluded Target Test ===")

        try:
            authorize_target(
                target="admin.example.com",
                program_name=test_name,
                operation="passive"
            )

            print("[FAIL] Excluded target was accepted.")

        except ReconAuthorizationError as error:
            print("[BLOCKED]", error)

        # Filter discovered targets
        print("\n=== Discovered Targets Filtering ===")

        discovered = [
            "shop.example.com",
            "api.example.com",
            "admin.example.com",
            "outside.com",
            "shop.example.com"
        ]

        filtered = filter_in_scope_targets(
            discovered,
            test_name
        )

        print("\nIn Scope:")

        for target in filtered["in_scope"]:
            print("  +", target)

        print("\nOut of Scope:")

        for item in filtered["out_of_scope"]:
            print(
                "  -",
                item["target"],
                ":",
                item["reason"]
            )

        print("\n=== All Authorization Tests Completed ===")

    except Exception as error:
        print("[ERROR]", error)

    finally:
        # Remove only this temporary test scope
        if test_file and test_file.exists():
            test_file.unlink()
            print("\nTemporary test scope removed.")
