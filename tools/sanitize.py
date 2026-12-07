"""Turn raw `show running-config` captures into publishable configs.

- Removes CLI prompts, capture headers and duplicated captures.
- Removes Cisco licence banners (exec/incoming/login).
- Replaces every secret (password hashes, routing protocol keys, BGP
  passwords, line passwords) with a placeholder.

Usage: python tools/sanitize.py RAW_FILE OUTPUT_FILE
"""

import re
import sys

PLACEHOLDER = "<REDACTED>"

# (pattern, replacement) applied line by line.
SECRET_RULES = [
    (re.compile(r"^(\s*(?:enable|username \S+ privilege \d+) secret \d) \S+"), r"\1 " + PLACEHOLDER),
    (re.compile(r"^(\s*key-string) \S+"), r"\1 " + PLACEHOLDER),
    (re.compile(r"^(\s*ip ospf message-digest-key \d+ md5) \S+"), r"\1 " + PLACEHOLDER),
    (re.compile(r"^(\s*neighbor \S+ password) \S+"), r"\1 " + PLACEHOLDER),
    (re.compile(r"^(\s*password) \S+"), r"\1 " + PLACEHOLDER),
    (re.compile(r"^(\s*snmp-server community) \S+"), r"\1 " + PLACEHOLDER),
]

NOISE = re.compile(r"^(\S+#.*|Building configuration\.\.\.|Current configuration : .*|! Last configuration change.*)$")
BANNER_START = re.compile(r"^banner (exec|incoming|login) \^C")


def sanitize(text: str) -> str:
    lines = text.splitlines()

    # Some captures contain the running-config twice: keep the last one.
    starts = [i for i, line in enumerate(lines) if line.rstrip().endswith("#show running-config")]
    if len(starts) > 1:
        lines = lines[starts[-1]:]

    out = []
    in_banner = False
    for line in lines:
        if in_banner:
            if "^C" in line:
                in_banner = False
            continue
        if BANNER_START.match(line):
            in_banner = not line.rstrip().endswith("^C") or line.count("^C") < 2
            continue
        if NOISE.match(line.strip()):
            continue
        for pattern, replacement in SECRET_RULES:
            line = pattern.sub(replacement, line)
        out.append(line.rstrip())

    # Collapse runs of "!" separators and blank lines.
    cleaned = []
    for line in out:
        if line in ("!", "") and cleaned and cleaned[-1] in ("!", ""):
            continue
        cleaned.append(line)
    while cleaned and cleaned[0] in ("!", ""):
        cleaned.pop(0)
    return "\n".join(cleaned).rstrip() + "\n"


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8", errors="replace") as src:
        result = sanitize(src.read())
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as dst:
        dst.write(result)


if __name__ == "__main__":
    main()
