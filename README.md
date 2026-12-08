
# WANTAM V3

## Advanced Website Security Scanner

WANTAM is a modular Python-based security assessment
tool built for authorized website assessments and
local dependency analysis.

### Features

- Modular detection rule registry
- HTTP security configuration analysis
- Cookie security checks
- HTTPS configuration checks
- Server information disclosure detection
- Python dependency analysis
- OSV vulnerability intelligence
- CVE alias identification
- False-positive suppression
- JSON reporting
- Terminal-based interface

### Installation

    git clone https://github.com/drickkamande-tech/WANTAM.git

    cd WANTAM

    python -m venv venv

Activate the environment:

Windows:

    venv\Scripts\activate

Linux:

    source venv/bin/activate

Install requirements:

    pip install -r requirements.txt

### Usage

Website assessment:

    python wantam.py scan -u https://example.com

JSON report:

    python wantam.py scan -u https://example.com --json

Dependency assessment:

    python wantam.py deps -f requirements.txt

Dependency report:

    python wantam.py deps -f requirements.txt --json

View registered rules:

    python wantam.py rules

### Rule Registry

WANTAM uses independently registered detection
modules.

The long-term development target is 1,000+
documented security detection rules.

Each rule should contain:

- Unique rule ID
- Description
- Severity
- Evidence
- Confidence
- Remediation
- References

### Vulnerability Intelligence

WANTAM integrates with the OSV vulnerability
database for supported package ecosystems.

Internet access is required for live lookups.

### False Positives

Reviewed findings can be suppressed using:

    config/suppressions.json

Suppressed findings remain available in reports.

### Reports

JSON reports are generated in:

    reports/

### Troubleshooting

Missing dependencies:

    pip install -r requirements.txt

Python not recognized:

Install Python and configure PATH.

DNS errors:

Check the domain and internet connection.

SSL errors:

Check the target certificate and system
certificate configuration.

OSV unavailable:

Check internet connectivity and retry later.

### Security Notice

Only assess systems you own or have explicit
authorization to test.

WANTAM V3 performs non-destructive checks.
It does not guarantee detection of all vulnerabilities.

### Version

3.0.0
