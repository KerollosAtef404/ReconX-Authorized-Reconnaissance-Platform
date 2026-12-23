
import ipaddress
import re

from urllib.parse import urlsplit


class TargetValidationError(Exception):
    """Raised when a target is invalid."""
    pass


def normalize_target(value):
    """
    Normalize a user-provided domain, IP, or URL.

    Examples:
        example.com
        https://example.com
        192.168.1.10
        https://sub.example.com/path

    Returns:
        A normalized hostname or IP address.
    """

    if not isinstance(value, str):
        raise TargetValidationError("Target must be text.")

    value = value.strip()

    if not value:
        raise TargetValidationError("Target cannot be empty.")

    if any(char.isspace() for char in value):
        raise TargetValidationError(
            "Target must not contain spaces."
        )

    # Support domain/IP or complete URL.
    if "://" not in value:
        value = "//" + value

    try:
        parsed = urlsplit(value)
    except ValueError:
        raise TargetValidationError("Invalid target format.")

    # Only HTTP and HTTPS are supported.
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        raise TargetValidationError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if parsed.username or parsed.password:
        raise TargetValidationError(
            "Credentials are not allowed in targets."
        )

    try:
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise TargetValidationError("Invalid port number.")
    except ValueError:
        raise TargetValidationError("Invalid port number.")

    host = parsed.hostname

    if not host:
        raise TargetValidationError(
            "Could not extract a hostname from target."
        )

    host = host.rstrip(".").lower()

    # Check whether target is an IP address.
    try:
        address = ipaddress.ip_address(host)
        return str(address)

    except ValueError:
        pass

    # Convert international domain names to ASCII.
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetValidationError("Invalid domain name.")

    if len(host) > 253:
        raise TargetValidationError("Domain name is too long.")

    labels = host.split(".")

    if len(labels) < 2:
        raise TargetValidationError(
            "Enter a fully qualified domain name or an IP address."
        )

    label_pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    for label in labels:
        if not label_pattern.fullmatch(label):
            raise TargetValidationError(
                f"Invalid domain label: {label}"
            )

    if len(labels[-1]) < 2:
        raise TargetValidationError(
            "Invalid top-level domain."
        )

    return host


def get_target_type(target):
    """Return whether the normalized target is an IP or domain."""

    try:
        ipaddress.ip_address(target)
        return "ip"

    except ValueError:
        return "domain"


if __name__ == "__main__":

    test_targets = [
        "example.com",
        "https://example.com",
        "https://sub.example.com/login",
        "192.168.1.10",
        "HTTPS://EXAMPLE.COM/"
    ]

    for item in test_targets:
        try:
            normalized = normalize_target(item)

            print(
                f"[VALID] {item} -> "
                f"{normalized} ({get_target_type(normalized)})"
            )

        except TargetValidationError as error:
            print(f"[INVALID] {item}: {error}")
