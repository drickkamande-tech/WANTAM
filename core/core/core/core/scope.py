
import socket
import ipaddress
from urllib.parse import urlsplit, urlunsplit


def validate_target(value):
    if not value.startswith(("https://", "http://")):
        value = "https://" + value

    parsed = urlsplit(value)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Unsupported protocol.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid target.")

    if parsed.port not in (None, 80, 443):
        raise ValueError("Only standard HTTP/HTTPS ports are allowed.")

    if parsed.query or parsed.fragment:
        raise ValueError("Query strings and fragments are not accepted.")

    hostname = parsed.hostname

    try:
        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("DNS resolution failed.")

    if not addresses:
        raise ValueError("No target addresses found.")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError("Non-public network target rejected.")

    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path or "/",
        "",
        ""
    ))
