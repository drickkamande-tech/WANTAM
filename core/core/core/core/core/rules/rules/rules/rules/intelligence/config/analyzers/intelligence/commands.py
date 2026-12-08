
import argparse
import subprocess
import sys

BANNER = r"""
 __        __    _    _   _ _____
 \ \      / /   / \  | \ | |_   _|
  \ \ /\ / /   / _ \ |  \| | | |
   \ V  V /   / ___ \| |\  | | |
    \_/\_/   /_/   \_\_| \_| |_|

       WANTAM V3 COMMAND CENTER
       ADVANCED SECURITY SCANNER
"""


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="WANTAM V3 Command Launcher"
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True
    )

    scan = sub.add_parser("scan", help="Website security assessment")
    scan.add_argument("-u", "--url", required=True)
    scan.add_argument("--json", action="store_true")

    deps = sub.add_parser("deps", help="Dependency analysis")
    deps.add_argument("-f", "--file", required=True)
    deps.add_argument("--json", action="store_true")

    sub.add_parser("rules", help="Show registered rules")

    args = parser.parse_args()

    if args.command == "scan":
        command = [
            sys.executable, "wantam.py",
            "scan", "-u", args.url
        ]

        if args.json:
            command.append("--json")

    elif args.command == "deps":
        command = [
            sys.executable, "wantam.py",
            "deps", "-f", args.file
        ]

        if args.json:
            command.append("--json")

    elif args.command == "rules":
        command = [
            sys.executable, "wantam.py", "rules"
        ]

    try:
        subprocess.run(command, check=False)

    except KeyboardInterrupt:
        print("\nWANTAM operation interrupted.")

    except OSError as error:
        print(f"Launcher error: {error}")


if __name__ == "__main__":
    main()
