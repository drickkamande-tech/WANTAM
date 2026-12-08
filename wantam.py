
import argparse
import os
import sys

from colorama import Fore, Style, init

from core.scanner import scan_website
from core.registry import registry
from core.reporter import save_report
from analyzers.dependencies import analyze_requirements


init(autoreset=True)


BANNER = r"""
 __        __    _    _   _ _____   _    __  __
 \ \      / /   / \  | \ | |_   _| / \  |  \/  |
  \ \ /\ / /   / _ \ |  \| | | |  / _ \ | |\/| |
   \ V  V /   / ___ \| |\  | | | / ___ \| |  | |
    \_/\_/   /_/   \_\_| \_| |_|/_/   \_\_|  |_|

       ADVANCED WEBSITE SECURITY SCANNER
                    VERSION 3.0.0
"""


def banner():
    print(Fore.CYAN + Style.BRIGHT + BANNER)
    print(Fore.WHITE + "  Modular Detection | CVE Intelligence")
    print(Fore.WHITE + "  Dependency Analysis | Security Configuration")
    print(Fore.CYAN + "=" * 58)
    print(Fore.YELLOW + "  Authorized security assessments only.")
    print(Fore.CYAN + "=" * 58 + "\n")


def show_findings(results):
    findings = results["findings"]

    print(Fore.CYAN + "\n========== WANTAM RESULTS ==========")
    print(f"Target: {results['target']}")
    print(f"HTTP Status: {results['status_code']}")
    print(f"Rules executed: {results['checks_performed']}")
    print(f"Total findings: {len(findings)}")

    visible = [f for f in findings if not f["suppressed"]]

    print(f"Active findings: {len(visible)}")
    print(f"Suppressed findings: {len(findings) - len(visible)}")

    for item in findings:
        if item["suppressed"]:
            continue

        color = {
            "CRITICAL": Fore.RED,
            "HIGH": Fore.RED,
            "MEDIUM": Fore.YELLOW,
            "LOW": Fore.BLUE,
            "INFO": Fore.WHITE
        }.get(item["severity"], Fore.WHITE)

        print("\n" + color + f"[{item['rule_id']}] {item['title']}")
        print(f"Severity: {item['severity']}")
        print(f"Confidence: {item['confidence']}")
        print(f"Evidence: {item['evidence']}")
        print(f"Recommendation: {item['recommendation']}")


def main():
    parser = argparse.ArgumentParser(
        description="WANTAM V3 Security Scanner"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Assess an authorized website")
    scan.add_argument("-u", "--url", required=True)
    scan.add_argument("--json", action="store_true")

    deps = sub.add_parser(
        "deps",
        help="Analyze a local Python requirements file"
    )
    deps.add_argument("-f", "--file", required=True)
    deps.add_argument("--json", action="store_true")

    sub.add_parser("rules", help="Show registered detection rules")

    args = parser.parse_args()

    banner()

    try:
        if args.command == "scan":
            print(Fore.CYAN + "[*] Initializing website assessment...")
            results = scan_website(args.url)

            show_findings(results)

            if args.json:
                path = save_report(results)
                print(Fore.GREEN + f"\n[+] Report saved: {path}")

        elif args.command == "deps":
            print(Fore.CYAN + "[*] Analyzing local dependencies...")
            results = analyze_requirements(args.file)

            for item in results:
                print(f"\nPackage: {item['package']}")
                print(f"Status: {item['status']}")

                for vulnerability in item.get("vulnerabilities", []):
                    print(
                        Fore.RED +
                        f"  Vulnerability: {vulnerability['id']}"
                    )
                    print(
                        "  Summary: " + vulnerability["summary"]
                    )

            if args.json:
                path = save_report({
                    "tool": "WANTAM",
                    "version": "3.0.0",
                    "dependency_results": results
                })
                print(Fore.GREEN + f"\n[+] Report saved: {path}")

        elif args.command == "rules":
            print(Fore.CYAN + f"Registered rules: {registry.count()}")

            for rule_id in sorted(registry.rules):
                print(Fore.GREEN + f"[+] {rule_id}")

    except (ValueError, OSError) as error:
        print(Fore.RED + f"\n[!] {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
