
from core.models import Finding
from core.registry import registry


def check_csp(context):
    response = context["response"]

    if "Content-Security-Policy" not in response.headers:
        return [Finding(
            rule_id="WANTAM-WEB-001",
            title="Missing Content Security Policy",
            severity="MEDIUM",
            description="The response lacks a CSP header.",
            evidence="Content-Security-Policy header not found.",
            recommendation="Configure a suitable Content Security Policy."
        )]

    return []


def check_hsts(context):
    response = context["response"]

    if context["https"] and not response.headers.get(
        "Strict-Transport-Security"
    ):
        return [Finding(
            rule_id="WANTAM-WEB-002",
            title="Missing HSTS",
            severity="MEDIUM",
            description="HTTPS response lacks an HSTS policy.",
            evidence="Strict-Transport-Security header not found.",
            recommendation="Configure an appropriate HSTS policy."
        )]

    return []


def check_nosniff(context):
    response = context["response"]

    if response.headers.get(
        "X-Content-Type-Options", ""
    ).lower() != "nosniff":
        return [Finding(
            rule_id="WANTAM-WEB-003",
            title="Missing MIME Sniffing Protection",
            severity="LOW",
            description="The response does not set nosniff.",
            evidence="X-Content-Type-Options is missing or incorrect.",
            recommendation="Set X-Content-Type-Options: nosniff."
        )]

    return []


def check_referrer(context):
    response = context["response"]

    if not response.headers.get("Referrer-Policy"):
        return [Finding(
            rule_id="WANTAM-WEB-004",
            title="Missing Referrer Policy",
            severity="LOW",
            description="No Referrer-Policy header was detected.",
            evidence="Referrer-Policy header not found.",
            recommendation="Set an appropriate Referrer-Policy."
        )]

    return []


def check_server_disclosure(context):
    server = context["response"].headers.get("Server")

    if server:
        return [Finding(
            rule_id="WANTAM-WEB-005",
            title="Server Information Disclosure",
            severity="INFO",
            description="The server identifies its software in HTTP headers.",
            evidence=f"Server: {server}",
            recommendation="Minimize unnecessary server identification."
        )]

    return []


registry.register("WANTAM-WEB-001", check_csp)
registry.register("WANTAM-WEB-002", check_hsts)
registry.register("WANTAM-WEB-003", check_nosniff)
registry.register("WANTAM-WEB-004", check_referrer)
registry.register("WANTAM-WEB-005", check_server_disclosure)
