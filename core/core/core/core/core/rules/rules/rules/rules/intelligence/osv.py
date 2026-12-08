
import requests


OSV_API = "https://api.osv.dev/v1/query"

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "WANTAM/3.0.0"
})


def query_osv(package, version, ecosystem):
    payload = {
        "package": {
            "name": package,
            "ecosystem": ecosystem
        },
        "version": version
    }

    try:
        response = SESSION.post(
            OSV_API,
            json=payload,
            timeout=15
        )

        response.raise_for_status()
        data = response.json()

        results = []

        for item in data.get("vulns", []):
            results.append({
                "id": item.get("id", "UNKNOWN"),
                "aliases": item.get("aliases", []),
                "summary": item.get("summary", "No summary available"),
                "references": [
                    reference.get("url")
                    for reference in item.get("references", [])
                    if reference.get("url")
                ]
            })

        return results

    except requests.RequestException:
        return [{
            "id": "OSV-UNAVAILABLE",
            "summary": "Vulnerability intelligence service unavailable.",
            "aliases": [],
            "references": []
        }]
