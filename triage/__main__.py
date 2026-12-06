"""Run the analyzer on a local file or start the local dashboard."""

import argparse
import json
from pathlib import Path

from .analyzer import MAX_BYTES, analyze


def main():
    parser = argparse.ArgumentParser(description="Offline phishing triage for saved .eml files")
    commands = parser.add_subparsers(dest="command", required=True)
    file_command = commands.add_parser("analyze", help="Analyze one .eml file and print JSON")
    file_command.add_argument("file", type=Path)
    dashboard = commands.add_parser("dashboard", help="Serve the dashboard on loopback")
    dashboard.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    if args.command == "dashboard":
        from .server import serve

        try:
            serve(args.port)
        except (OSError, ValueError, OverflowError) as error:
            parser.exit(1, f"Could not start the dashboard: {error}\n")
        return

    if args.file.suffix.lower() != ".eml":
        parser.error("Choose a saved .eml file.")
    try:
        with args.file.open("rb") as file:
            report = analyze(file.read(MAX_BYTES + 1), args.file.name)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not analyze the email: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
