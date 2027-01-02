"""Remove personal data and tokens from logs before you share them."""

import argparse
import base64
import gzip
import zlib
import io
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

__version__ = "0.2.1"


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


# Stand-ins that follow "password" or "token" in a log without being one.
PLACEHOLDER = re.compile(
    r"(?i:none|null|nil|true|false|undefined|required|expired|missing|invalid|empty)[.:)\]}]*"
    # What a framework or an earlier cleaning leaves behind.
    r"|(?i:[\[(*]*(?:filtered|redacted|hidden|masked|removed|censored)[\])*.]*)|[xX]{3,}"
    r"|\*{3,}|%s|%\(\w+\)s|\$\{[^}]*\}?|\$[A-Z_][A-Z0-9_]*|\{\{?\s*[\w.]*\s*\}{0,2}")


# Code that reads a secret from the environment, with nothing typed in to fall back on.
ENV_LOOKUP = re.compile(
    r"(?:(?:process|import\.meta)\.env(?:\.\w+|\[[\"']\w+[\"']\])"
    r"|os\.environ\[[\"']\w+[\"']\]|(?:os\.getenv|os\.environ\.get|System\.getenv)\([\"']\w+[\"']\)"
    r"|ENV\[[\"']\w+[\"']\])(?=[ \t]*(?:[,;)}\]]|$))", re.M)


TOKEN_COUNT = re.compile(r"(?i)(?:max|min|num|prompt|completion|total|input|output|cached|reasoning)"
                         r"[_-]?token[\"']?\s*[:=]\s*[\"']?\Z")


def _login(text: str) -> bool:
    """Base64 of "user:password", as Docker and npm configuration files keep it."""
    try:
        decoded = base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("utf-8")
    except ValueError:
        return False
    return ":" in decoded and decoded.isprintable()


def _ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# Matches inside longer names too: DB_PASSWORD, client_secret, refreshToken.
KEYS = (r"(?:password|passwd|pwd|secret(?:[_-](?:access[_-])?key)?"
        r"|api[_-]?key|access[_-]?key|token)")

# "=", ":", the ":=" of Go and Pascal, and the "=>" of Ruby and PHP hashes.
IS = r"(?:=>|:=|[=:])"

# (kind, pattern, extra test). A group called "v" limits what gets replaced.
RULES = [
    # "=" only pads the end: in "Bearer expires_in=3600" what follows is another setting.
    ("token", r"(?i)\b(?:bearer|basic)\s+(?P<v>[A-Za-z0-9._~+/-]{8,}={0,2})(?![A-Za-z0-9._~+/=-])",
     # "basic authentication" is a phrase, not a credential.
     lambda t: not (t.rstrip(".").isalpha() and (t.islower() or t.istitle()))),
    ("token", r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", None),
    ("token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
              r"|sk-[A-Za-z0-9_-]{32,}|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}"
              r"|npm_[A-Za-z0-9]{36}|[sr]k_(?:live|test)_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{24,}"
              r"|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}"
              r"|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}|do[opr]_v1_[a-f0-9]{64})", None),
    # Password hashes can be cracked at leisure once they are shared.
    ("secret", r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$[A-Za-z0-9$=,+/.-]{30,}", None),
    ("token", r"\bya29\.[A-Za-z0-9_-]{30,}", None),
    # Airtable, Terraform Cloud, Sentry, Supabase, Grafana Cloud, Mailgun and Fly.io.
    ("token", r"\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b", None),
    ("token", r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}", None),
    ("token", r"\bsntry[su]_[A-Za-z0-9+/=_-]{40,}", None),
    ("token", r"\bsb_secret_[A-Za-z0-9_-]{20,}", None),
    ("token", r"\bglc_[A-Za-z0-9+/]{32,}={0,2}", None),
    ("token", r"\bkey-[0-9a-f]{32}\b", None),
    ("token", r"\bfm[12]_[A-Za-z0-9+/=_-]{40,}", None),
    ("token", r"\bGOCSPX-[A-Za-z0-9_-]{28}", None),
    ("token", r"\bdapi[a-f0-9]{32}\b", None),
    ("token", r"\bpul-[a-f0-9]{40}\b", None),
    ("token", r"\bdp\.pt\.[A-Za-z0-9]{43}\b", None),
    ("token", r"\bdckr_pat_[A-Za-z0-9_-]{27}", None),
    ("token", r"\brubygems_[a-f0-9]{48}\b", None),
    ("token", r"\bglrt-[A-Za-z0-9_-]{20,}", None),
    ("token", r"\bnfp_[A-Za-z0-9]{36,}\b", None),
    ("token", r"\bsbp_[a-f0-9]{40}\b", None),
    ("token", r"\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{32,}", None),
    ("token", r"\bATATT3[A-Za-z0-9_=-]{50,}", None),
    ("token", r"\bntn_[A-Za-z0-9]{40,}\b", None),
    ("token", r"\bfigd_[A-Za-z0-9_-]{40,}", None),
    ("token", r"\bNRAK-[A-Z0-9]{27}\b", None),
    ("token", r"\bsq0(?:atp-[A-Za-z0-9_-]{22}|csp-[A-Za-z0-9_-]{43})", None),
    ("token", r"\bgsk_[A-Za-z0-9]{52}\b", None),
    ("token", r"\br8_[A-Za-z0-9]{37}\b", None),
    ("token", r"https://[A-Za-z0-9-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@/_-]{40,}", None),
    ("token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b", None),
    ("token", r"\bxapp-\d-[A-Z0-9]+-\d+-[A-Za-z0-9]{32,}", None),
    ("token", r"\b[0-9a-f]{32}-us\d{1,2}\b", None),
    ("token", r"\bglsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}\b", None),
    ("token", r"\bhv[sb]\.[A-Za-z0-9_-]{24,}", None),
    ("token", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", None),
    ("token", r"\blin_api_[A-Za-z0-9]{40}\b", None),
    ("token", r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b", None),
    # SendGrid and PyPI keys, and the bot key inside a Telegram address.
    ("token", r"\b(?:SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|pypi-AgE[A-Za-z0-9_-]{50,})", None),
    ("token", r"\bapi\.telegram\.org/(?:file/)?bot(?P<v>\d+:[A-Za-z0-9_-]{30,})", None),
    # A webhook address is itself the key: anyone who has it can post.
    ("token", r"\bhooks\.slack\.com/(?:services|workflows)/(?P<v>[A-Za-z0-9/_-]{20,})", None),
    ("token", r"\bdiscord(?:app)?\.com/api/webhooks/\d+/(?P<v>[A-Za-z0-9_-]{30,})", None),
    ("token", r"(?i)authorization[\"']?\s*[:=]\s*[\"']?(?:token|apikey)\s+(?P<v>[^\s\"',;]{8,})", None),
    # Azure storage keys, and the signature that makes a shared or presigned link work.
    ("secret", r"(?i)\bAccountKey=(?P<v>[A-Za-z0-9+/]{20,}={0,2})", None),
    ("secret", r"(?i)[?&](?:sig|signature|x-amz-signature|x-goog-signature)="
               r"(?P<v>[A-Za-z0-9%+/_=-]{16,})", None),
    # JSON that was logged inside another string has escaped quotes.
    ("secret", rf'(?i){KEYS}\\"\s*:\s*\\"(?P<v>(?:(?!\\").){{3,}})\\"', None),
    ("secret", rf"(?i)<[\w.:-]{{0,60}}?{KEYS}>(?P<v>[^<]{{3,}})</", None),
    ("secret", rf"(?i)(?<![\w-])--[\w-]{{0,40}}?{KEYS}\s+(?P<q>[\"'])(?P<v>(?:(?!(?P=q)).){{3,}})(?P=q)", None),
    ("secret", rf"(?i)(?<![\w-])--[\w-]{{0,40}}?{KEYS}\s+(?P<v>[^\s\"'<>-][^\s\"'<>]{{2,}})", None),
    # user:password given to curl; numbers alone are a user and group id.
    ("secret", r"(?<!\S)(?:-u|--user)\s+[\"']?[^\s:\"']+:(?P<v>[^\s\"'<>]{3,})",
     lambda t: not t.isdigit()),
    # mysql takes the password glued to -p.
    ("secret", r"\b(?:mysql|mysqldump|mysqladmin|mariadb)(?![\w-])[^|;&\n]{0,200}?\s-p"
               r"(?P<v>[^\s\"'<>-][^\s\"'<>]{2,})", None),
    ("secret", rf"(?i)(?:passphrase|(?:db|smtp|mail|redis|mysql|ftp)_pass)[\"']?\s*{IS}\s*"
               r"(?P<q>[\"']?)(?P<v>[^\s\"'&,;<>]{3,})(?P=q)", None),
    # sshpass and the docker login family take the password after -p.
    ("secret", r"\b(?:sshpass(?:\s+-v)?(?=\s+-p)|(?:docker|podman|helm registry) login(?![\w-]))[^|;&\n]{0,200}?(?<=\s)-p"
               r"\s*(?P<q>[\"']?)(?P<v>[^\s\"'<>-][^\s\"'<>]{2,})(?P=q)", None),
    ("secret", r"\bredis-cli\b.{0,200}?\s-a\s+[\"']?(?P<v>[^\s\"'<>-][^\s\"'<>]{2,})", None),
    # In a database connection string a password runs to the next ";", spaces included.
    ("secret", r"(?i)\b(?:server|data source|user id|uid|database|initial catalog)=[^\n]{0,300}?;"
               r"[ \t]*(?:password|pwd)=(?P<v>[^;\"'{<\s][^;\"'<\r\n]{2,}?)(?=;|[\"']|[ \t\r]*$)",
     None),
    # Connection strings put a value with ; in braces.
    ("secret", rf"(?i){KEYS}\s*=\s*\{{(?P<v>[^}}]{{3,}})\}}", None),
    # SQL in a database log: PASSWORD 'x' and IDENTIFIED BY 'x', with no "=" between.
    ("secret", r"(?i)\b(?:(?:user|role|grant)\b[^\n;]{0,200}?\bidentified\s+(?:with\s+['\"]?\w+['\"]?\s+)?(?:by|as)(?:\s+password)?"
               r"|(?:with|encrypted|unencrypted)\s+password)\s+'(?P<v>(?:''|\\.|[^'\\\n]){3,})'", None),
    # Container and task definitions give a setting as {"name": "DB_PASSWORD", "value": "..."}.
    ("secret", rf'(?i)"name"\s*:\s*"[\w.-]{{0,60}}?{KEYS}"\s*,\s*"value"\s*:\s*"(?P<v>(?:\\.|[^"\\]){{3,}})"',
     None),
    # A quoted value can hold spaces, so it is tried before the unquoted form.
    ("secret", rf"(?i){KEYS}[\"']?\s*{IS}\s*(?P<q>[\"'])"
               r"(?P<v>(?:\\.|(?!(?P=q))[^\\\n]){3,}(?:\\(?=(?P=q)))?)(?P=q)", None),
    # An unquoted value may hold ";". What follows is kept only when it is a new "name=" setting
    # or a cookie attribute.
    ("secret", rf"(?i){KEYS}[\"']?\s*{IS}\s*(?P<v>(?!;)(?:[^\s\"'&,;<>]"
               r"|;(?!(?:HttpOnly|Secure)\b|[\w .\[\]-]{0,40}[=:])(?=[^\s\"'&,;<>])){3,})", None),
    # "pass=" also counts test results, so the value has to mix letters with something else.
    ("secret", r"(?i)(?<![\w.%-])(?:pass|pw)=(?P<q>[\"']?)(?P<v>[^\s\"'&,;<>]{4,})(?P=q)",
     lambda t: bool(re.search(r"[A-Za-z]", t) and re.search(r"[^A-Za-z]", t))),
    ("secret", r"(?i)\b(?:session(?:[_-]?id)?|sid|jsessionid|phpsessid)=(?P<v>[^\s;&,\"'<>]{8,})", None),
    ("secret", r'"auth"\s*:\s*"(?P<v>[A-Za-z0-9+/]{8,}={0,2})"', _login),
    # An address inside another address has its "=" written as %3D and its "&" as %26.
    ("secret", rf"(?i){KEYS}%3D(?P<v>(?:(?!%26|%23)[^\s\"'&,;<>]){{3,}})", None),
    ("secret", r"(?i)\bsubscription-key[\"']?\s*[:=]\s*[\"']?(?P<v>[A-Za-z0-9]{16,})", None),
    # Login cookies, only on a Cookie line: "auth=" elsewhere is usually a setting.
    ("secret", r"(?i)\bcookie:[^\n]{0,300}?\b(?:auth|auth_token|remember(?:_me|_token)?)="
               r"(?P<v>[^\s;,\"'<>]{8,})", None),
    ("secret", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]*:(?P<v>[^\s/\"'<>]+)@", None),
    ("email", r"(?<![\w.+-])[\w.+-]+(?:'[\w.+-]+)*(?:@|%40)[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}", None),
    ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", _iban),
    ("iban", r"\b[a-z]{2}\d{2}[a-z0-9]{11,30}\b",
     lambda t: t[:2].upper() in IBAN_COUNTRIES and _iban(t)),
    ("card", r"(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-])", _card),
    ("mac", r"(?<![\w:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![\w:-])", None),
    # Only numbers written with a country code; others look like any long number.
    ("phone", r"(?<![\w(])\(0\d{1,4}\)[ -]?\d{3,4}[ -]?\d{3,4}(?![\w-])", None),
    ("phone", r"(?<![\w+.:-])\+[1-9]\d{0,2}(?:[ .-]?(?:\(\d{1,4}\)|\d{1,12})){1,5}(?![\w-])",
     # A single dot makes it a decimal number, such as a change or a coordinate.
     lambda t: 9 <= sum(c.isdigit() for c in t) <= 15 and not re.fullmatch(r"\+\d+\.\d+", t)),
    # Browsers write their version as Chrome/120.0.0.0, which is not an address.
    ("ip", r"(?<![\w.])(?!(?<=[A-Za-z]/)\d{1,3}\.0\.0\.0(?![\d.]))(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)",
     _ip),
    ("ip", r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])",
     lambda t: len(t) > 6 and _ip(t)),
]
COMPILED = [(kind, re.compile(pattern), test) for kind, pattern, test in RULES]


# Terminal escape sequences: colours, cursor moves and the like.
COLOUR = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")


def start_of_value(match) -> int:
    """How far into the match the part to replace begins."""
    return match.start("v") - match.start() if "v" in match.groupdict() else 0


class Scrubber:
    """Replaces each value with a label, the same label every time it appears."""

    def __init__(self, skip=(), also=(), keep_private=False, allow=()):
        self.keep_private = keep_private
        self.skip = set(skip)
        self.also = [re.compile(pattern) for pattern in also]
        self.allow = [re.compile(pattern) for pattern in allow]
        self.seen = {}
        # How many different values of each kind, so a new one is numbered without recounting.
        self.distinct = Counter()
        self.counts = Counter()
        self.in_key = False

    def _label(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.seen:
            self.distinct[kind] += 1
            self.seen[key] = f"<{kind}_{self.distinct[kind]}>"
        self.counts[kind] += 1
        return self.seen[key]

    def _allowed(self, value: str) -> bool:
        return any(pattern.fullmatch(value) for pattern in self.allow)

    def _keys(self, text: str) -> str:
        """Replace private key blocks, which usually run over many lines."""
        body = text.rstrip("\r\n")
        ending = text[len(body):]
        out = ""
        while body:
            if self.in_key:
                end = KEY_END.search(body)
                if not out:
                    self.counts["key"] += 1
                    out = "<private_key>"
                if not end:
                    return out + ending
                self.in_key, body = False, body[end.end():]
            else:
                begin = KEY_BEGIN.search(body)
                if not begin:
                    return out + body + ending
                out += body[:begin.start()]
                self.counts["key"] += 1
                out += "<private_key>"
                self.in_key, body = True, body[begin.end():]
                end = KEY_END.search(body)
                if not end:
                    return out + ending
                self.in_key, body = False, body[end.end():]
        return out + ending

    def line(self, text: str) -> str:
        """The line with its values replaced.

        Colour codes end in a letter that touches the next word, which hides it from
        the patterns. A coloured line with something to remove loses its colours.
        """
        plain = COLOUR.sub("", text)
        if plain == text:
            return self._scrub(text)
        before = sum(self.counts.values())
        cleaned = self._scrub(plain)
        return text if sum(self.counts.values()) == before else cleaned

    def _scrub(self, text: str) -> str:
        if "key" not in self.skip:
            text = self._keys(text)
        for kind, pattern, test in COMPILED:
            if kind in self.skip:
                continue

            def replace(match, kind=kind, test=test):
                whole = match.group(0)
                value = match.groupdict().get("v") or whole
                if value.startswith("<") or (kind == "secret" and PLACEHOLDER.fullmatch(value)):
                    return whole
                # PWD=/home/alice in sudo lines and environment dumps is the working directory.
                if (kind == "secret" and value.startswith("/") and re.search(
                        r"(?<![A-Za-z_])(?:OLD)?PWD=\Z",
                        match.string[max(0, match.start() - 4):match.start() + start_of_value(match)])):
                    return whole
                if kind == "secret" and ENV_LOOKUP.match(
                        match.string, match.start() + start_of_value(match)):
                    return whole
                # arn:aws:secretsmanager:...:secret:prod/db names a secret without holding it.
                if kind == "secret" and re.search(
                        r"\barn:aws[\w-]*:secretsmanager:[\w-]*:\d*:secret:\Z",
                        match.string[max(0, match.start() - 80):match.start() + start_of_value(match)]):
                    return whole
                # max_token=4096 in the logs of a language model is a count, not a credential.
                if kind == "secret" and value.isdigit() and TOKEN_COUNT.search(
                        match.string[max(0, match.start() - 20):match.start() + start_of_value(match)]):
                    return whole
                # 0.0.0.0 means "every address" and points at nobody.
                if kind == "ip" and value == "0.0.0.0":
                    return whole
                if self._allowed(value):
                    return whole
                if test and not test(value):
                    # A word in capitals after an IBAN ("... 00 BIC") looks like one more group.
                    while kind == "iban" and " " in value and not test(value):
                        value = value.rsplit(" ", 1)[0]
                    if not test(value) or self._allowed(value):
                        return whole
                if kind == "ip" and self.keep_private and ipaddress.ip_address(value).is_private:
                    return whole
                start = start_of_value(match)
                return whole[:start] + self._label(kind, value) + whole[start + len(value):]

            text = pattern.sub(replace, text)
        for pattern in self.also:
            text = pattern.sub(
                lambda m: m.group(0) if not m.group(0) or self._allowed(m.group(0))
                else self._label("custom", m.group(0)), text)
        return text


def lines(stream):
    """Text lines of a log, or ValueError if it cannot be read as text."""
    head = stream.peek(4096)[:4096]
    utf16 = head.startswith((b"\xff\xfe", b"\xfe\xff"))
    if not utf16 and (head.startswith(b"\x1f\x8b") or b"\0" in head):
        raise ValueError("compressed or binary file, not checked")
    # surrogateescape keeps unusual bytes exactly as they were
    text = io.TextIOWrapper(stream, encoding="utf-16" if utf16 else "utf-8",
                            errors="replace" if utf16 else "surrogateescape", newline="\n")
    try:
        for line in text:
            if "\0" in line:
                raise ValueError("binary data in the file, not fully checked")
            yield line
    finally:
        text.detach()


def _expand(names):
    """Files as given, and every file inside any folder."""
    found = []
    for name in names:
        path = Path(name)
        if name != "-" and path.is_dir():
            inside = sorted(str(p) for p in path.rglob("*")
                            if p.is_file() and ".git" not in p.parts)
            if not inside:
                raise ValueError(f"no files in {name}")
            found += inside
        else:
            found.append(name)
    return found


def _escape(text: str, is_property: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if is_property else text


def main(argv=None):
    parser = argparse.ArgumentParser(prog="logscrub", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("files", nargs="*", help="log files or folders; standard input if none")
    parser.add_argument("--keep", action="append", default=[],
                        choices=sorted({k for k, _, _ in RULES} | {"key"}), help="leave this kind in")
    parser.add_argument("--also", action="append", default=[], metavar="REGEX",
                        help="also remove text matching this, such as customer numbers")
    parser.add_argument("--allow", action="append", default=[], metavar="REGEX",
                        help="leave in a value the whole of which matches this, such as a public address")
    parser.add_argument("--keep-private-ips", action="store_true",
                        help="leave addresses such as 10.x and 192.168.x in")
    parser.add_argument("-o", "--output", help="write the cleaned log here")
    parser.add_argument("--check", action="store_true",
                        help="list the lines that have something, exit 1 if any do")
    parser.add_argument("--github", action="store_true",
                        help="with --check, print GitHub Actions annotations")
    parser.add_argument("--json", action="store_true",
                        help="with --check, print the lines that have something as JSON")
    parser.add_argument("--list-kinds", action="store_true", help="show what is removed and stop")
    args = parser.parse_args(argv)
    if args.list_kinds:
        print("\n".join(sorted({k for k, _, _ in RULES} | {"key"})))
        return 0
    if args.github and not args.check:
        parser.error("--github needs --check")
    if args.json and (not args.check or args.github):
        parser.error("--json needs --check, without --github")
    try:
        scrubber = Scrubber(args.keep, args.also, args.keep_private_ips, args.allow)
    except re.error as error:
        parser.error(f"--also or --allow is not a valid pattern: {error}")
    try:
        # Listed before the output is created, so a run never reads what it writes.
        names = _expand(args.files or ["-"])
    except ValueError as error:
        print(f"logscrub: {error}", file=sys.stderr)
        return 2
    out = None if args.check else sys.stdout.buffer
    if args.output and not args.check:
        # Opening the output would empty an input of the same name.
        if any(f != "-" and Path(f).resolve() == Path(args.output).resolve() for f in args.files):
            parser.error("--output must not be one of the input files")
        # An earlier result inside one of the folders is not an input either.
        target = Path(args.output).resolve()
        names = [n for n in names if n == "-" or Path(n).resolve() != target]
        try:
            out = open(args.output, "wb")
        except OSError as error:
            print(f"logscrub: {error}", file=sys.stderr)
            return 2
    status = 0
    found = []
    for name in names:
        label = "stdin" if name == "-" else name
        scrubber.in_key = False
        try:
            stream = sys.stdin.buffer if name == "-" else open(name, "rb")
            # Rotated logs are usually gzipped.
            if name != "-" and stream.peek(2)[:2] == b"\x1f\x8b":
                stream.close()
                stream = gzip.open(name, "rb")
            try:
                for number, line in enumerate(lines(stream), 1):
                    before = Counter(scrubber.counts)
                    cleaned = scrubber.line(line)
                    if not args.check:
                        out.write(cleaned.encode("utf-8", "surrogateescape"))
                        continue
                    # Only the kinds are reported, never the values themselves.
                    kinds = ", ".join(sorted(scrubber.counts - before))
                    if not kinds:
                        continue
                    if args.json:
                        found.append({"file": label, "line": number, "kinds": kinds.split(", ")})
                    elif args.github:
                        print(f"::error file={_escape(label, True)},line={number},"
                              f"title=logscrub::{kinds}")
                    else:
                        print(f"{label}:{number}: {kinds}")
            finally:
                if name != "-":
                    stream.close()
        except BrokenPipeError:
            raise
        except (OSError, ValueError, EOFError, zlib.error) as error:
            print(f"logscrub: {label}: {error}", file=sys.stderr)
            if args.github:
                print(f"::error file={_escape(label, True)},title=logscrub::"
                      f"{_escape(str(error))}")
            status = 2
    if args.output and not args.check:
        out.close()
    if args.json:
        print(json.dumps(found, indent=2))
    summary = ", ".join(f"{n} {kind}" for kind, n in sorted(scrubber.counts.items()))
    print(f"logscrub: {summary or 'nothing'} {'found' if args.check else 'removed'}",
          file=sys.stderr)
    return status or (1 if args.check and scrubber.counts else 0)


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    sys.exit(run())
