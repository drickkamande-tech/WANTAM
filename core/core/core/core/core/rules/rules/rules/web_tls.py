
from core.models import Finding
from core.registry import registry


def check_https(context):
    if not context["https"]:
        return [Finding(
            rule_id="WANTAM-TLS-001",
            title="HTTPS Not Used",
            severity="HIGH",
            description="The requested website uses HTTP.",
            evidence="The assessment target uses an HTTP URL.",
            recommendation="Deploy HTTPS and redirect HTTP to HTTPS."
        )]

    return []


registry.register("WANTAM-TLS-001", check_https)
