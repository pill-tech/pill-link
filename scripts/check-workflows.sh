#!/usr/bin/env bash
# Offline security check of the GitHub Actions workflows. Needs only bash and
# python3's standard library.
#
#   scripts/check-workflows.sh [DIR]     DIR defaults to .github/workflows
#
# Every workflow:
#   - is not triggered by pull_request_target or workflow_run
#   - has top-level `permissions:` of exactly `contents: read`
#   - pins every `uses:` to owner/repo@<40-hex commit SHA>
#   - gives every actions/checkout `persist-credentials: false`
#   - gives every job `timeout-minutes`
#   - has no ${{ }} inside `run:` (pass values through `env:`)
# Release workflows (named release*, or with any write permission) also:
#   - use only the actions in RELEASE_ACTIONS below, each reviewed for caching
#   - use no GitHub Actions cache: a cache another workflow run wrote must
#     never reach a job that can publish
#   - pin by digest the images docker/setup-qemu-action and
#     docker/setup-buildx-action run (privileged)
#
# The standard library has no YAML parser, so this reads the plain block style
# the workflows use and rejects everything else (anchors, tags, flow mappings,
# escapes, multi-line plain or quoted strings, ...): what it cannot read, it
# never passes.
# Exit codes: 0 all workflows pass, 1 a workflow does not, 2 setup error.

set -euo pipefail

command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 2; }
# A DIR given is relative to the caller, the default to the repository.
[[ $# -gt 0 ]] || cd "$(dirname "$0")/.."

exec python3 -I - "${1:-.github/workflows}" <<'PY'
import re
import sys
from pathlib import Path


class Unreadable(Exception):
    def __init__(self, line, why):
        super().__init__(why)
        self.line = line


class Map(dict):
    """A mapping. `at` holds the line of each key, `line` its first line."""

    def __init__(self, line):
        super().__init__()
        self.line = line
        self.at = {}


KEY = re.compile(r"""("[^"\\]*"|'[^']*'|[A-Za-z0-9_][A-Za-z0-9_./-]*) *:(?: +|$)""")
QUOTED = re.compile(r"""("[^"\\]*"|'(?:[^']|'')*') *(?:#.*)?$""")
FLOW_ITEM = re.compile(r"""\s*("[^"\\]*"|'[^']*'|[A-Za-z0-9_][^,\[\]{}'"#:]*)\s*$""")
# Everything Python or YAML could take for a line break or an invisible
# character, tabs included (allowed only inside block scalars).
CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufeff]")


def unquote(text):
    if text[0] == "'":
        return text[1:-1].replace("''", "'")
    return text[1:-1] if text[0] == '"' else text.strip()


class Reader:
    def __init__(self, text):
        self.lines = text.split("\n")
        self.i = 0
        for n, line in enumerate(self.lines, 1):
            if CONTROL.search(line):
                raise Unreadable(n, "control character or non-LF line break")

    def fail(self, why):
        raise Unreadable(min(self.i, len(self.lines) - 1) + 1, why)

    def peek(self):
        """Moves to the next line with content: (indent, text) or (-1, '')."""
        while self.i < len(self.lines):
            line = self.lines[self.i]
            text = line.lstrip(" ")
            if text.strip() and text[0] != "#":
                if "\t" in line:
                    self.fail("tab outside a block scalar")
                return len(line) - len(text), text.rstrip()
            self.i += 1
        return -1, ""

    def document(self):
        indent, _ = self.peek()
        if indent != 0:
            self.fail("expected a mapping at the start of a line")
        root = self.block(0)
        if self.peek()[0] != -1:
            self.fail("unexpected content or indentation")
        return root

    def block(self, indent):
        text = self.peek()[1]
        if text == "-" or text.startswith("- "):
            return self.sequence(indent)
        return self.mapping(indent)

    def nested(self, indent, in_mapping):
        """The value of a `key:` or `-` with nothing after it."""
        deeper, text = self.peek()
        if deeper > indent:
            return self.block(deeper)
        if in_mapping and deeper == indent and (text == "-" or text.startswith("- ")):
            return self.sequence(deeper)
        return None

    def mapping(self, indent):
        out = Map(self.i + 1)
        while True:
            here, text = self.peek()
            if here < indent:
                return out
            if here > indent:
                self.fail("unexpected indentation or multi-line string")
            if text == "-" or text.startswith("- "):
                return out
            m = KEY.match(text)
            if not m:
                self.fail("expected a plain `key:`")
            key = unquote(m[1])
            if key in out:
                self.fail(f"duplicate key '{key}'")
            out.at[key] = self.i + 1
            out[key] = self.value(text[m.end():], indent, True)

    def sequence(self, indent):
        out = []
        while True:
            here, text = self.peek()
            if here > indent:
                self.fail("unexpected indentation or multi-line string")
            if here < indent or not (text == "-" or text.startswith("- ")):
                return out
            rest = text[1:].lstrip(" ")
            if rest.startswith("- ") or rest == "-" or KEY.match(rest):
                # A block on the dash's own line: read it as if on its own line.
                column = indent + len(text) - len(rest)
                self.lines[self.i] = " " * column + rest
                out.append(self.block(column))
            else:
                out.append(self.value(rest, indent, False))

    def value(self, text, indent, in_mapping):
        if not text or text[0] == "#":
            self.i += 1
            return self.nested(indent, in_mapping)
        if text[0] in "|>":
            return self.block_scalar(text, indent)
        if text[0] in "\"'":
            m = QUOTED.match(text)
            if not m:
                self.fail("multi-line or escaped quoted string")
            out = unquote(m[1])
        else:
            text = re.split(r" +#", text, maxsplit=1)[0].rstrip()
            if text == "{}":
                out = Map(self.i + 1)
            elif text[0] == "[":
                out = self.flow_sequence(text)
            elif text[0] in "&*!%@`{}],?" or text.startswith("- ") or re.search(r":(?: |$)", text):
                self.fail("anchor, alias, tag, flow mapping or ambiguous string")
            else:
                out = text
        self.i += 1
        return out

    def flow_sequence(self, text):
        if text[-1] != "]":
            self.fail("multi-line flow sequence")
        out = []
        for item in text[1:-1].split(",") if text[1:-1].strip() else []:
            m = FLOW_ITEM.match(item)
            if not m:
                self.fail("only plain items are read in a flow sequence")
            out.append(unquote(m[1]))
        return out

    def block_scalar(self, header, indent):
        """Folded (`>`) text keeps its line breaks here."""
        if not re.fullmatch(r"[|>]-?(?: +#.*)?", header):
            self.fail("block scalar with an indentation indicator or `+`")
        self.i += 1
        body, width = [], None
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.strip(" "):
                here = len(line) - len(line.lstrip(" "))
                if width is None:
                    if here <= indent:
                        break
                    width = here
                if here < width:
                    break
            body.append(line[width or 0:])
            self.i += 1
        text = "\n".join(body).rstrip("\n")
        return text + "\n" if text and header[1:2] != "-" else text


# owner/repo[/path]@SHA, with no empty, `.` or `..` segment: those would name an
# action in a way the checks by name below do not see.
SHA_PINNED = re.compile(r"\w[\w.-]*(?:/(?!\.{1,2}[/@])[\w.-]+)+@[0-9a-f]{40}", re.ASCII)
IMAGE = r"\w[\w./:-]*@sha256:[0-9a-f]{64}"
# The actions a release workflow may use. Before adding one, check that it uses
# no GitHub Actions cache, or has an input that turns it off (CACHES_BY_DEFAULT).
RELEASE_ACTIONS = {
    "actions/attest-build-provenance",
    "actions/checkout",
    "actions/download-artifact",
    "actions/upload-artifact",
    "docker/build-push-action",
    "docker/login-action",
    "docker/metadata-action",
    "docker/setup-buildx-action",
    "docker/setup-qemu-action",
    "dtolnay/rust-toolchain",
}
# Those that use the GitHub Actions cache unless this input is false.
CACHES_BY_DEFAULT = {
    "docker/setup-qemu-action": "cache-image",
    "docker/setup-buildx-action": "cache-binary",
}
# Those that run a privileged image: the input that names it, and all it may
# say. buildx splits driver-opts at commas and lets a later image= win, so
# nothing may stand beside the image.
RUNS_IMAGE = {
    "docker/setup-qemu-action": ("image", re.compile(IMAGE, re.ASCII)),
    "docker/setup-buildx-action": ("driver-opts", re.compile("image=" + IMAGE, re.ASCII)),
}
# Text that turns on the GitHub Actions cache wherever it stands.
CACHE_TEXT = ("type=gha", "sccache_gha_enabled")


def texts(node, line):
    """Every key and string in `node`, with its line."""
    if isinstance(node, str):
        yield line, node
    elif isinstance(node, Map):
        for key, value in node.items():
            yield node.at[key], key
            yield from texts(value, node.at[key])
    elif isinstance(node, list):
        for value in node:
            yield from texts(value, line)


def readable_permissions(permissions):
    if isinstance(permissions, Map):
        return all(value in ("read", "write", "none") for value in permissions.values())
    return permissions in ("read-all", "write-all")


def can_write(node):
    """Whether a workflow or job asks for a write permission, or may."""
    if "permissions" not in node:
        return False
    given = node["permissions"]
    if not readable_permissions(given):
        return True
    return given == "write-all" or isinstance(given, Map) and "write" in given.values()


def check_case(node, where, report):
    for key in node:
        if key != key.lower():
            report(node.at[key], f"{where}: write the key '{key}' in lower case")


def check(path, root, report):
    check_case(root, "workflow", report)
    jobs = root.get("jobs")
    if not isinstance(jobs, Map) or not jobs:
        report(root.at.get("jobs", 1), "no jobs mapping")
        return

    on = root.get("on")
    events = [on] if isinstance(on, str) else on
    if not events or not all(isinstance(e, str) and re.fullmatch("[a-z_]+", e) for e in events):
        report(root.at.get("on", 1), "no readable `on:` triggers")
        events = []
    for event in events:
        if event in ("pull_request_target", "workflow_run"):
            line = on.at[event] if isinstance(on, Map) else root.at["on"]
            report(line, f"trigger {event} runs with secrets and a write token on outside input")

    if root.get("permissions") != {"contents": "read"}:
        report(root.at.get("permissions", 1), "top-level permissions must be exactly `contents: read`")

    release = path.name.lower().startswith("release") or any(
        can_write(node) for node in (root, *jobs.values()) if isinstance(node, Map)
    )
    for line, text in texts(root, 1) if release else ():
        for cache in CACHE_TEXT:
            if cache in text.lower():
                report(line, f"release workflow uses the GitHub Actions cache ({cache})")

    for name, job in jobs.items():
        where = f"job {name}"
        if not isinstance(job, Map):
            report(jobs.at[name], f"{where}: not a mapping")
            continue
        check_case(job, where, report)
        if not re.fullmatch(r"[1-9][0-9]*", str(job.get("timeout-minutes"))):
            report(jobs.at[name], f"{where}: no timeout-minutes (a whole number)")
        if "permissions" in job and not readable_permissions(job["permissions"]):
            report(job.at["permissions"], f"{where}: no readable permissions")
        if "uses" in job:
            check_uses(job, where, release, report)
        steps = job.get("steps", [])
        if not isinstance(steps, list) or not all(isinstance(s, Map) for s in steps):
            report(job.at["steps"], f"{where}: steps is not a list of mappings")
            continue
        for step in steps:
            check_step(step, where, release, report)


def check_uses(node, where, release, report):
    uses = node["uses"]
    if not isinstance(uses, str) or not SHA_PINNED.fullmatch(uses):
        report(node.at["uses"], f"{where}: `uses: {uses}` is not pinned to a 40-hex commit SHA")
    action = str(uses).split("@")[0].lower()
    if release and action not in RELEASE_ACTIONS:
        report(node.at["uses"], f"{where}: {action} is not an action reviewed for release workflows")
    return action


def check_step(step, where, release, report):
    check_case(step, where, report)
    if "run" in step and "${{" in str(step["run"]):
        report(step.at["run"], f"{where}: ${{{{ }}}} inside run; pass the value through env")
    if "uses" not in step:
        return
    line = step.at["uses"]
    action = check_uses(step, where, release, report)
    given = step.get("with") or Map(line)
    if not isinstance(given, Map):
        report(step.at["with"], f"{where}: with is not a mapping")
        return
    # GitHub matches input names without regard to case.
    inputs = {key.lower(): value for key, value in given.items()}
    if len(inputs) != len(given):
        report(step.at["with"], f"{where}: the same input is given twice")

    if f"{action}/".startswith("actions/checkout/") and inputs.get("persist-credentials") != "false":
        report(line, f"{where}: actions/checkout without persist-credentials: false")
    if not release:
        return
    for name, value in inputs.items():
        disabled = ("true",) if name.startswith("no-cache") else ("false", "", None)
        if "cache" in name and value not in disabled:
            report(line, f"{where}: {action} with {name}: {value} in a release workflow")
    off = CACHES_BY_DEFAULT.get(action)
    if off and inputs.get(off) != "false":
        report(line, f"{where}: {action} without {off}: false in a release workflow")
    image, pinned = RUNS_IMAGE.get(action, (None, None))
    if image and not pinned.fullmatch(str(inputs.get(image))):
        report(line, f"{where}: {action} without {image}: naming only an image pinned by @sha256 digest")
    if action == "docker/setup-buildx-action" and "append" in inputs:
        report(line, f"{where}: {action} with append: its nodes can run other images")


def setup_error(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(2)


folder = Path(sys.argv[1])
try:
    files = sorted(p for p in folder.iterdir() if p.suffix.lower() in (".yml", ".yaml"))
except OSError as e:
    setup_error(f"cannot list {folder}: {e.strerror}")
if not files:
    setup_error(f"no workflows in {folder}")

problems = 0
for path in files:
    def report(line, message):
        global problems
        problems += 1
        print(f"{path}:{line}: {message}", file=sys.stderr)

    try:
        # newline="": Python would otherwise turn CR into LF before CONTROL runs.
        with path.open(encoding="utf-8", newline="") as f:
            root = Reader(f.read()).document()
        if isinstance(root, Map):
            check(path, root, report)
        else:
            report(1, "not a mapping")
    except Unreadable as e:
        report(e.line, f"cannot check this YAML: {e}")
    except (OSError, UnicodeDecodeError) as e:
        report(1, f"cannot read the file: {e}")

if problems:
    print(f"{problems} problem(s) in {len(files)} workflow(s)", file=sys.stderr)
    sys.exit(1)
print(f"all {len(files)} workflow(s) pass")
PY
