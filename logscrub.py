"""Remove personal data and tokens from logs before you share them."""

import argparse
import ipaddress
import re
import sys
from collections import Counter

__version__ = "0.1.0"


def _luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def _card(text: str) -> bool:
    digits = re.sub(r"[ -]", "", text)
    return 13 <= len(digits) <= 19 and digits[0] in "23456" and _luhn(digits)


def _iban(text: str) -> bool:
    value = text.replace(" ", "").upper()
    if not 15 <= len(value) <= 34:
        return False
    return int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1


IBAN_COUNTRIES = frozenset(
    "AD AT BE BG CH CY CZ DE DK EE ES FI FR GB GI GR HR HU IE IS IT LI LT LU LV MC MT "
    "NL NO PL PT RO SE SI SK SM VA".split())


def _ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# Matches inside longer names too: DB_PASSWORD, client_secret, refreshToken.
KEYS = (r"(?:password|passwd|pwd|secret(?:[_-](?:access[_-])?key)?"
        r"|api[_-]?key|access[_-]?key|token)")

# (kind, pattern, extra test). A group called "v" limits what gets replaced.
RULES = [
    ("token", r"(?i)\b(?:bearer|basic)\s+(?P<v>[A-Za-z0-9._~+/=-]{8,})", None),
    ("token", r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", None),
    ("token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
              r"|sk-[A-Za-z0-9_-]{32,}|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}"
              r"|npm_[A-Za-z0-9]{36}|[sr]k_live_[A-Za-z0-9]{20,})", None),
    ("token", r"(?i)authorization[\"']?\s*[:=]\s*(?:token|apikey)\s+(?P<v>[^\s\"',;]{8,})", None),
    # A quoted value can hold spaces, so it is tried before the unquoted form.
    ("secret", rf"(?i){KEYS}[\"']?\s*[=:]\s*(?P<q>[\"'])(?P<v>(?:(?!(?P=q)).){{3,}})(?P=q)", None),
    ("secret", rf"(?i){KEYS}[\"']?\s*[=:]\s*(?P<v>[^\s\"'&,;<>]{{3,}})", None),
    ("secret", r"(?i)\bsession(?:[_-]?id)?=(?P<v>[^\s;&,\"'<>]{8,})", None),
    ("secret", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]*:(?P<v>[^\s/@]+)@", None),
    ("email", r"(?<![\w.+-])[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}", None),
    ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", _iban),
    ("iban", r"\b[a-z]{2}\d{2}[a-z0-9]{11,30}\b",
     lambda t: t[:2].upper() in IBAN_COUNTRIES and _iban(t)),
    ("card", r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-])", _card),
    ("ip", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)", _ip),
    ("ip", r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
     lambda t: len(t) > 6 and _ip(t)),
]
COMPILED = [(kind, re.compile(pattern), test) for kind, pattern, test in RULES]


class Scrubber:
    """Replaces each value with a label, the same label every time it appears."""

    def __init__(self, skip=()):
        self.skip = set(skip)
        self.seen = {}
        self.counts = Counter()

    def _label(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.seen:
            number = sum(1 for k, _ in self.seen if k == kind) + 1
            self.seen[key] = f"<{kind}_{number}>"
        self.counts[kind] += 1
        return self.seen[key]

    def line(self, text: str) -> str:
        for kind, pattern, test in COMPILED:
            if kind in self.skip:
                continue

            def replace(match, kind=kind, test=test):
                whole = match.group(0)
                value = match.groupdict().get("v") or whole
                if value.startswith("<") or (test and not test(value)):
                    return whole
                start = match.start("v") - match.start() if "v" in match.groupdict() else 0
                return whole[:start] + self._label(kind, value) + whole[start + len(value):]

            text = pattern.sub(replace, text)
        return text


def main(argv=None):
    parser = argparse.ArgumentParser(prog="logscrub", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("files", nargs="*", help="log files; standard input if none")
    parser.add_argument("--keep", action="append", default=[],
                        choices=sorted({k for k, _, _ in RULES}), help="leave this kind in")
    parser.add_argument("--check", action="store_true",
                        help="print nothing; exit 1 if anything would be removed")
    args = parser.parse_args(argv)
    scrubber = Scrubber(args.keep)
    try:
        for name in args.files or ["-"]:
            stream = sys.stdin.buffer if name == "-" else open(name, "rb")
            try:
                for raw in stream:
                    # surrogateescape keeps unusual bytes exactly as they were
                    cleaned = scrubber.line(raw.decode("utf-8", "surrogateescape"))
                    if not args.check:
                        sys.stdout.buffer.write(cleaned.encode("utf-8", "surrogateescape"))
            finally:
                if name != "-":
                    stream.close()
    except OSError as error:
        print(f"logscrub: {error}", file=sys.stderr)
        return 2
    summary = ", ".join(f"{n} {kind}" for kind, n in sorted(scrubber.counts.items()))
    print(f"logscrub: {summary or 'nothing'} {'found' if args.check else 'removed'}",
          file=sys.stderr)
    return 1 if args.check and scrubber.counts else 0


if __name__ == "__main__":
    sys.exit(main())
