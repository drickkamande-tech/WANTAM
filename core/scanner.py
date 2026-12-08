
import requests

from core.scope import validate_target
from core.registry import registry
from core.reporter import apply_suppressions

# Importing these modules registers their rules.
import rules.web_headers
import rules.web_cookies
import rules.web_tls
import rules.web_configuration


def scan_website(target):
    target = validate_target(target)

    session = requests.Session()

    session.trust_env = False

    session.headers.update({
        "User-Agent": "WANTAM/3.0.0",
        "Accept": "text/html"
    })

    try:
        response = session.get(
            target,
            timeout=10,
            allow_redirects=False,
            verify=True,
            stream=True
        )

        try:
            if response.status_code in (301, 302, 303, 307, 308):
                raise ValueError(
                    "Redirect received. Review the destination "
                    "and authorize it separately before scanning."
                )

            if response.status_code >= 500:
                pass

            context = {
                "response": response,
                "https": target.startswith("https://")
            }

            findings = registry.run(context)
            findings = apply_suppressions(findings)

            return {
                "tool": "WANTAM",
                "version": "3.0.0",
                "target": target,
                "status_code": response.status_code,
                "checks_performed": registry.count(),
                "findings": [
                    finding.to_dict()
                    for finding in findings
                ]
            }

        finally:
            response.close()

    finally:
        session.close()
