
import json
import subprocess
import ipaddress


POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'

$items = @(Get-NetAdapter | ForEach-Object {
    $adapter = $_

    $cfg = Get-NetIPConfiguration -InterfaceIndex $adapter.ifIndex `
        -ErrorAction SilentlyContinue

    $ips = @()
    $prefixes = @()
    $gateways = @()
    $dns = @()
    $profile = ""

    if ($cfg) {
        $ips = @($cfg.IPv4Address | ForEach-Object {
            $_.IPAddress
        })

        $prefixes = @($cfg.IPv4Address | ForEach-Object {
            $_.PrefixLength
        })

        $gateways = @($cfg.IPv4DefaultGateway | ForEach-Object {
            $_.NextHop
        })

        $dns = @($cfg.DNSServer.ServerAddresses)

        if ($cfg.NetProfile) {
            $profile = $cfg.NetProfile.Name
        }
    }

    [PSCustomObject]@{
        InterfaceAlias = $adapter.Name
        Description = $adapter.InterfaceDescription
        Status = [string]$adapter.Status
        MacAddress = $adapter.MacAddress
        IPv4Addresses = @($ips)
        PrefixLengths = @($prefixes)
        Gateways = @($gateways)
        DnsServers = @($dns)
        NetworkProfile = $profile
    }
})

ConvertTo-Json -InputObject $items -Depth 5 -Compress
"""


def is_ipv4(address):
    """Check whether an address is a valid IPv4 address."""

    try:
        return ipaddress.ip_address(address).version == 4
    except ValueError:
        return False


def get_network_interfaces():
    """Discover Windows network adapters and their IPv4 configuration."""

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                POWERSHELL_SCRIPT
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=True
        )

        raw_data = json.loads(result.stdout)

        if isinstance(raw_data, dict):
            raw_data = [raw_data]

        interfaces = []

        for adapter in raw_data:

            status = adapter.get("Status", "")

            ips = adapter.get("IPv4Addresses") or []
            prefixes = adapter.get("PrefixLengths") or []

            if not isinstance(ips, list):
                ips = [ips]

            if not isinstance(prefixes, list):
                prefixes = [prefixes]

            gateways = adapter.get("Gateways") or []
            dns_servers = adapter.get("DnsServers") or []

            if not isinstance(gateways, list):
                gateways = [gateways]

            if not isinstance(dns_servers, list):
                dns_servers = [dns_servers]

            # Ignore network configuration of disconnected adapters
            if status.lower() != "up":
                ips = []
                prefixes = []
                gateways = []
                dns_servers = []

            # Keep only valid IPv4 DNS servers
            dns_servers = [
                dns for dns in dns_servers
                if dns and is_ipv4(dns)
            ]

            # Keep only valid IPv4 gateways
            gateways = [
                gateway for gateway in gateways
                if gateway and is_ipv4(gateway)
            ]

            networks = []

            for ip, prefix in zip(ips, prefixes):

                if not ip or prefix is None:
                    continue

                try:
                    interface = ipaddress.IPv4Interface(
                        f"{ip}/{prefix}"
                    )

                    # Ignore APIPA / Link-local addresses
                    if interface.ip.is_link_local:
                        continue

                    networks.append({
                        "ip": str(interface.ip),
                        "subnet": str(interface.network),
                        "cidr": interface.network.prefixlen,
                        "netmask": str(interface.netmask)
                    })

                except ValueError:
                    continue

            interfaces.append({
                "name": adapter.get("InterfaceAlias", ""),
                "description": adapter.get("Description", ""),
                "status": status,
                "mac_address": adapter.get("MacAddress", ""),
                "network_profile": adapter.get("NetworkProfile", ""),
                "ipv4": networks,
                "gateways": gateways,
                "dns_servers": dns_servers
            })

        return interfaces

    except subprocess.TimeoutExpired:
        raise RuntimeError("Network discovery timed out.")

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            error.stderr.strip() or "PowerShell command failed."
        )

    except json.JSONDecodeError:
        raise RuntimeError("Could not parse network information.")

    except FileNotFoundError:
        raise RuntimeError("PowerShell was not found.")


if __name__ == "__main__":

    try:
        results = get_network_interfaces()

        print("\n========== NETWORK DISCOVERY ==========\n")

        for item in results:

            print(f"Interface : {item['name']}")
            print(f"Status    : {item['status']}")
            print(f"MAC       : {item['mac_address']}")

            for network in item["ipv4"]:
                print(f"IPv4      : {network['ip']}")
                print(f"Subnet    : {network['subnet']}")
                print(f"Netmask   : {network['netmask']}")
                print(f"CIDR      : /{network['cidr']}")

            print(
                f"Gateway   : "
                f"{', '.join(item['gateways']) or 'N/A'}"
            )

            print(
                f"DNS       : "
                f"{', '.join(item['dns_servers']) or 'N/A'}"
            )

            print("-" * 40)

    except RuntimeError as error:
        print(f"[ERROR] {error}")
