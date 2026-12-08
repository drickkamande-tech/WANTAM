
import json
from pathlib import Path
from datetime import datetime, timezone


def apply_suppressions(findings):
    path = Path("config/suppressions.json")

    if not path.exists():
        return findings

    config = json.loads(path.read_text(encoding="utf-8"))

    suppressions = {
        item["rule_id"]: item["reason"]
        for item in config.get("suppressions", [])
    }

    for finding in findings:
        if finding.rule_id in suppressions:
            finding.suppressed = True
            finding.suppression_reason = suppressions[
                finding.rule_id
            ]

    return findings


def save_report(data, filename=None):
    Path("reports").mkdir(exist_ok=True)

    if filename is None:
        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d_%H%M%S")

        filename = f"wantam_{timestamp}.json"

    output = Path("reports") / filename

    output.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8"
    )

    return str(output)
