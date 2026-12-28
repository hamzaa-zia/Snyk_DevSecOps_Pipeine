"""Write bounded Snyk CLI diagnostics without token or fixture-source values."""

import argparse
import os
from pathlib import Path
import re


def sanitize(cli_output_path: Path, source_root: Path) -> str:
    text = cli_output_path.read_text(encoding="utf-8", errors="replace")[:65536]
    token = os.environ.get("SNYK_TOKEN", "")
    if token:
        text = text.replace(token, "[REDACTED]")

    text = re.sub(r"(?i)(authorization\s*:\s*(?:bearer|token)\s+)\S+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(snyk[_-]?token\s*[=:]\s*)\S+", r"\1[REDACTED]", text)

    source_lines = set()
    for path in source_root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            try:
                source_lines.update(
                    line.strip()
                    for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if len(line.strip()) >= 8
                )
            except OSError:
                continue
    for source_line in sorted(source_lines, key=len, reverse=True):
        text = text.replace(source_line, "[source excerpt omitted]")

    ansi_escape = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
    lines = []
    for line in ansi_escape.sub("", text).splitlines():
        line = line.strip()
        if line:
            lines.append(line[:400])
        if len(lines) == 40:
            break
    if not lines:
        return "Snyk CLI returned an error without usable diagnostics; stdout and scan findings are suppressed."
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exit-code", type=int, required=True)
    parser.add_argument("--cli-output-file", type=Path, required=True)
    parser.add_argument("--output-file", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    args = parser.parse_args()

    if args.exit_code == 0:
        message = "Snyk scan completed with exit code 0; stdout is suppressed."
    elif args.exit_code == 1:
        message = "Snyk scan completed with findings (exit code 1); see JSON/SARIF reports. Stdout is suppressed."
    else:
        message = sanitize(args.cli_output_file, args.source_root)

    args.output_file.write_text(message + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
