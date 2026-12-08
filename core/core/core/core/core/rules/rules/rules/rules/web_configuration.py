
from core.models import Finding
from core.registry import registry


def check_permissions_policy(context):
    response = context["response"]

    if not response.headers.get("Permissions-Policy"):
        return [Finding(
            rule_id="WANTAM-CONFIG-001",
            title="Missing Permissions Policy",
            severity="LOW",
            description="Browser feature permissions are not explicitly restricted.",
            evidence="Permissions-Policy header not found.",
            recommendation="Configure Permissions-Policy for required features."
        )]

    return []


def check_x_powered_by(context):
    value = context["response"].headers.get("X-Powered-By")

    if value:
        return [Finding(
            rule_id="WANTAM-CONFIG-002",
            title="Technology Disclosure",
            severity="LOW",
            description="The response exposes technology information.",
            evidence=f"X-Powered-By: {value}",
            recommendation="Remove unnecessary technology-identification headers."
        )]

    return []


registry.register("WANTAM-CONFIG-001", check_permissions_policy)
registry.register("WANTAM-CONFIG-002", check_x_powered_by)
