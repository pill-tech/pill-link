#!/usr/bin/env bash
# Tests for scripts/check-workflows.sh: a pair of good workflows passes, and
# each case below breaks one thing in them and must be caught.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK="$ROOT/scripts/check-workflows.sh"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

GOOD="$WORK/good"
CASE="$WORK/case"
OUT="$WORK/out"
SHA="0123456789abcdef0123456789abcdef01234567"
DIGEST="sha256:${SHA}${SHA:0:24}"
mkdir "$GOOD"

cat >"$GOOD/ci.yml" <<YML
# A comment: with a colon
name: ci
on:
  push:
    branches: [main, 'v*']
  pull_request:

permissions:
  contents: read

jobs:
  test:
    name: Test (\${{ matrix.os }})
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@$SHA # v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@$SHA
        with:
          node-version: 24
          cache: npm
      - name: Env, not interpolation
        env:
          REF: \${{ github.ref }}
        run: |
          # uses: not/a-step@v1
          echo "\$REF"

          echo "a: b"
      - run: echo done
YML
cat >"$GOOD/release.yml" <<YML
name: Release
on:
  push:
    tags: ['v*']
permissions:
  contents: read
jobs:
  docker:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      contents: read
      packages: write # push the image
    steps:
    - uses: actions/checkout@$SHA
      with:
        persist-credentials: false
    - uses: docker/setup-qemu-action@$SHA
      with:
        image: tonistiigi/binfmt@$DIGEST
        cache-image: false
    - uses: docker/setup-buildx-action@$SHA
      with:
        cache-binary: false
        driver-opts: image=moby/buildkit:v1.2.3@$DIGEST
    - uses: docker/build-push-action@$SHA
      with:
        context: .
        no-cache: true
YML

PASS=0
FAILED=0

# expect LABEL WANT_STATUS DIR [TEXT]: runs the check on DIR; TEXT must be in
# its output.
expect() {
	local status=0
	"$CHECK" "$3" >"$OUT" 2>&1 || status=$?
	if [[ "$status" -eq "$2" ]] && grep -qF -- "${4:-}" "$OUT"; then
		PASS=$((PASS + 1))
		printf 'ok   %s\n' "$1"
	else
		FAILED=$((FAILED + 1))
		printf 'FAIL %s: want exit %s with "%s", got %s\n' "$1" "$2" "${4:-}" "$status" >&2
		sed 's/^/     | /' "$OUT" >&2
	fi
}

# edit FILE OLD NEW: replaces the first OLD (which must be there) in a fresh
# copy of the good workflows. OLD and NEW take \n, \t and \r.
edit() {
	rm -rf "$CASE"
	cp -R "$GOOD" "$CASE"
	python3 -I - "$CASE/$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:]
for escape, char in (("\\n", "\n"), ("\\t", "\t"), ("\\r", "\r")):
    old, new = old.replace(escape, char), new.replace(escape, char)
with open(path, encoding="utf-8", newline="") as f:
    text = f.read()
if old not in text:
    sys.exit(f"test bug: {old!r} is not in {path}")
with open(path, "w", encoding="utf-8", newline="") as f:
    f.write(text.replace(old, new, 1))
PY
}
# bad LABEL FILE OLD NEW TEXT / good LABEL FILE OLD NEW
bad() {
	edit "$2" "$3" "$4"
	expect "$1" 1 "$CASE" "$5"
}
good() {
	edit "$2" "$3" "$4"
	expect "$1" 0 "$CASE"
}

expect "good workflows pass" 0 "$GOOD" "all 2 workflow(s) pass"
expect "this repository's workflows pass" 0 "$ROOT/.github/workflows"
mkdir "$WORK/empty"
expect "no workflows is a setup error" 2 "$WORK/empty" "no workflows"
expect "a missing directory is a setup error" 2 "$WORK/missing" "cannot list"
cd "$WORK"
expect "a relative directory is the caller's" 0 good "all 2 workflow(s) pass"
cd "$ROOT"

# Triggers.
trigger="with secrets and a write token"
bad "pull_request_target" ci.yml "  pull_request:" "  pull_request_target:" "ci.yml:6: trigger pull_request_target"
bad "workflow_run in a list" release.yml "on:\n  push:\n    tags: ['v*']" "on: [push, workflow_run]" "$trigger"
bad "pull_request_target alone, quoted key" release.yml "on:\n  push:\n    tags: ['v*']" '"on": pull_request_target' "$trigger"
bad "pull_request_target in a |- block" ci.yml "on:\n  push:\n    branches: [main, 'v*']\n  pull_request:\n" "on: |-\n  pull_request_target\n\n" "$trigger"
bad "pull_request_target in a >- block" ci.yml "on:\n  push:\n    branches: [main, 'v*']\n  pull_request:\n" "on: >-\n  pull_request_target\n\n" "$trigger"
bad "workflow_run in a - |- item" ci.yml "on:\n  push:\n    branches: [main, 'v*']\n  pull_request:\n" "on:\n  - push\n  - |-\n    workflow_run\n\n" "$trigger"
bad "a trigger with a line break" ci.yml "on:\n  push:\n    branches: [main, 'v*']\n  pull_request:\n" "on: |\n  pull_request_target\n\n" "no readable"
bad "no triggers" release.yml "on:\n  push:\n    tags: ['v*']\n" "" "no readable"

# Permissions.
perms="top-level permissions must be"
bad "no top-level permissions" ci.yml "permissions:\n  contents: read\n" "" "$perms"
bad "top-level write" ci.yml "contents: read" "contents: write" "$perms"
bad "an extra top-level permission" ci.yml "contents: read" "contents: read\n  id-token: write" "$perms"
bad "write-all in a |- block" ci.yml "permissions:\n  contents: read\n" "permissions: |-\n  write-all\n\n" "$perms"
bad "a job's permissions with a line break" ci.yml "    steps:" "    permissions: |\n      write-all\n\n    steps:" "job test: no readable permissions"
bad "a job's unknown permission value" ci.yml "    steps:" "    permissions:\n      contents: Write\n    steps:" "job test: no readable permissions"
bad "read-all" ci.yml "permissions:\n  contents: read" "permissions: read-all" "$perms"

# Pins.
pin="not pinned to a 40-hex"
bad "a tag" ci.yml "checkout@$SHA" "checkout@v4" "$pin"
bad "a tag with the SHA only in the comment" ci.yml "checkout@$SHA" "checkout@v4 # $SHA" "$pin"
bad "a short SHA" ci.yml "checkout@$SHA" "checkout@${SHA:0:12}" "$pin"
bad "a branch that starts with a SHA" ci.yml "checkout@$SHA" "checkout@$SHA-x" "$pin"
bad "no ref" ci.yml "checkout@$SHA" "checkout" "$pin"
bad "a local action" ci.yml "actions/checkout@$SHA" "./.github/actions/x" "$pin"
bad "a docker:// tag" ci.yml "actions/checkout@$SHA" "docker://alpine:3" "$pin"
bad "a quoted key and value" ci.yml "uses: actions/setup-node@$SHA" "\"uses\": 'actions/setup-node@v4'" "$pin"
bad "uses after other keys" ci.yml "- run: echo done" "- name: x\n        uses: a/b@main" "$pin"
bad "a reusable workflow on a branch" ci.yml "    steps:" "    uses: a/b/.github/workflows/c.yml@main\n    steps:" "$pin"
bad "a . segment" ci.yml "actions/checkout@$SHA" "actions/checkout/.@$SHA" "$pin"
bad "a . segment on setup-qemu-action" release.yml "setup-qemu-action@$SHA" "setup-qemu-action/.@$SHA" "$pin"
bad "a .. segment" ci.yml "actions/checkout@$SHA" "actions/checkout/../evil@$SHA" "$pin"
bad "a . segment as the repository" ci.yml "actions/setup-node@$SHA" "actions/./setup-node@$SHA" "$pin"
bad "an empty segment" ci.yml "actions/setup-node@$SHA" "actions/setup-node/@$SHA" "$pin"
good "an action in a subfolder, dots in its name" ci.yml "actions/setup-node@$SHA" "a/b.c/.github/x..y@$SHA"
good "a quoted pin" ci.yml "actions/setup-node@$SHA" "\"actions/setup-node@$SHA\""

# Checkout credentials.
creds="without persist-credentials: false"
bad "persist-credentials: true" ci.yml "persist-credentials: false" "persist-credentials: true" "$creds"
bad "persist-credentials from an expression" ci.yml "persist-credentials: false" 'persist-credentials: ${{ false }}' "$creds"
bad "no persist-credentials" ci.yml "persist-credentials: false" "fetch-depth: 0" "$creds"
bad "a checkout without with" ci.yml "- run: echo done" "- uses: Actions/Checkout@$SHA" "$creds"
bad "a checkout subpath" ci.yml "- run: echo done" "- uses: actions/checkout/sub@$SHA" "$creds"
bad "an input given twice in another case" ci.yml "persist-credentials: false" "persist-credentials: false\n          Persist-Credentials: true" "given twice"

# Timeouts.
bad "no timeout" ci.yml "    timeout-minutes: 10\n" "" "job test: no timeout-minutes"
bad "a timeout on a step only" ci.yml "    timeout-minutes: 10\n    steps:" "    steps:\n      - run: x\n        timeout-minutes: 5" "job test: no timeout-minutes"

# Expressions in run.
expr='${{ }} inside run'
bad "an expression in a run block" ci.yml 'echo "$REF"' 'echo "${{ github.ref }}"' "$expr"
bad "an expression after a blank line in a run block" ci.yml 'echo "a: b"' 'echo "${{ github.ref }}"' "$expr"
bad "an expression in a shell comment" ci.yml "# uses: not/a-step@v1" '# ${{ github.ref }}' "$expr"
bad "an expression in a one-line run" ci.yml "run: echo done" 'run: echo ${{ github.ref }}' "$expr"
bad "an expression in a quoted run" ci.yml "run: echo done" "run: 'echo \${{ github.ref }}'" "$expr"
bad "an expression in a folded run" ci.yml "run: echo done" 'run: >-\n          echo\n          ${{ github.ref }}' "$expr"

# Caches in release workflows.
bad "cache-image left on" release.yml "        cache-image: false\n" "" "without cache-image: false"
bad "cache-image: true" release.yml "cache-image: false" "cache-image: true" "without cache-image: false"
bad "cache-binary left on" release.yml "        cache-binary: false\n" "" "without cache-binary: false"
for action in actions/cache actions/cache/restore actions/setup-go actions/setup-node \
	actions-rust-lang/setup-rust-toolchain astral-sh/setup-uv gradle/actions/setup-gradle \
	jdx/mise-action oven-sh/setup-bun ruby/setup-ruby docker/build-push-action/sub; do
	bad "$action" release.yml "docker/build-push-action" "$action" "$action is not an action reviewed"
done
bad "a reusable workflow" release.yml "    steps:" "    uses: a/b/.github/workflows/c.yml@$SHA\n    steps:" "c.yml is not an action reviewed"
bad "a cache input" release.yml "context: ." "context: .\n        Enable-Cache: auto" "with enable-cache: auto"
bad "a cache input from an expression" release.yml "context: ." "context: .\n        cache: \${{ false }}" "with cache: \${{ false }}"
bad "no-cache: false" release.yml "no-cache: true" "no-cache: false" "with no-cache: false"
good "cache inputs turned off" release.yml "context: ." "context: .\n        cache: false\n        cache-from: ''\n        cache-to:"
sccache="(sccache_gha_enabled)"
bad "SCCACHE_GHA_ENABLED in the workflow's env" release.yml "jobs:" "env:\n  SCCACHE_GHA_ENABLED: 'true'\njobs:" "$sccache"
bad "SCCACHE_GHA_ENABLED in a job's env" release.yml "    steps:" "    env:\n      SCCACHE_GHA_ENABLED: 'true'\n    steps:" "$sccache"
bad "SCCACHE_GHA_ENABLED in a step's env" release.yml "context: ." "context: .\n      env:\n        SCCACHE_GHA_ENABLED: 'true'" "$sccache"
bad "SCCACHE_GHA_ENABLED set by a run" release.yml "    - uses: docker/build" "    - run: echo SCCACHE_GHA_ENABLED=1 >> \"\$GITHUB_ENV\"\n    - uses: docker/build" "$sccache"
bad "type=gha" release.yml "context: ." "context: .\n        cache-from: type=gha" "type=gha"
bad "type=gha in a multi-line input" release.yml "context: ." "context: .\n        cache-to: |\n          type=gha,mode=max" "type=gha"
bad "binfmt by tag" release.yml "binfmt@$DIGEST" "binfmt:latest" "without image: naming only"
bad "binfmt without a name" release.yml "tonistiigi/binfmt@$DIGEST" "':@$DIGEST'" "without image: naming only"
opts="without driver-opts: naming only"
buildkit="image=moby/buildkit:v1.2.3@$DIGEST"
bad "BuildKit by the action's default" release.yml "        driver-opts: $buildkit\n" "" "$opts"
bad "BuildKit by tag" release.yml "$buildkit" "image=moby/buildkit:v1.2.3" "$opts"
bad "driver-opts without an image" release.yml "$buildkit" "network=host" "$opts"
bad "a second image after a comma" release.yml "$buildkit" "$buildkit,image=evil" "$opts"
bad "a digest on another option" release.yml "$buildkit" "image=evil,env.X=a@$DIGEST" "$opts"
bad "a second image on another line" release.yml "$buildkit" "|\n          $buildkit\n          image=evil" "$opts"
bad "buildx nodes added by append" release.yml "cache-binary: false" "cache-binary: false\n        append: |\n          - endpoint: x" "with append"
good "BuildKit by digest alone" release.yml "buildkit:v1.2.3@" "buildkit@"
edit release.yml "cache-image: false" "cache-image: true"
mv "$CASE/release.yml" "$CASE/ship.yaml"
expect "a write permission makes any .yaml a release workflow" 1 "$CASE" "ship.yaml:18: job docker: docker/setup-qemu-action without cache-image"
edit release.yml "    permissions:\n      contents: read\n      packages: write # push the image\n" "    permissions: |-\n      write-all\n\n"
sed 's/cache-image: false/cache-image: true/' "$CASE/release.yml" >"$CASE/ship.yaml"
rm "$CASE/release.yml"
expect "write-all in a |- block makes a release workflow" 1 "$CASE" "docker/setup-qemu-action without cache-image"

# YAML the reader does not follow is refused, never passed.
unread="cannot check this YAML"
control="control character or non-LF line break"
bad "an anchor" ci.yml "run: echo done" "run: &a echo done" "$unread"
bad "an alias" ci.yml "- run: echo done" "- *a" "$unread"
bad "a tag" ci.yml "run: echo done" "run: !!str echo done" "$unread"
bad "a merge key" ci.yml "- run: echo done" "- run: x\n        <<: x" "$unread"
bad "a flow mapping step" ci.yml "- run: echo done" "- {uses: a/b@main}" "$unread"
bad "a flow mapping value" ci.yml "permissions:\n  contents: read" "permissions: {contents: read}" "$unread"
bad "a multi-line plain run" ci.yml "run: echo done" 'run: echo\n          ${{ github.ref }}' "$unread"
bad "a multi-line quoted run" ci.yml "run: echo done" 'run: "echo\n          ${{ github.ref }}"' "$unread"
bad "a plain run on the next line" ci.yml "run: echo done" 'run:\n          echo ${{ github.ref }}' "$unread"
bad "an escape in a string" ci.yml "run: echo done" 'run: "echo \u0024{{ github.ref }}"' "$unread"
bad "an escape in a key" ci.yml "- run: echo done" '- "\u0075ses": a/b@main' "$unread"
bad "an explicit key" ci.yml "- run: echo done" "- ? uses\n        : a/b@main" "$unread"
bad "an indentation indicator" ci.yml "run: |" "run: |2" "$unread"
bad "a block that keeps its last line breaks" ci.yml "run: |" "run: |+" "$unread"
bad "a duplicate key" ci.yml "- run: echo done" "- run: a\n        run: b" "duplicate key 'run'"
bad "a carriage return hiding a line in a comment" ci.yml "# A comment" "# A\ron: workflow_run" "$control"
bad "CRLF line breaks" ci.yml "name: ci\n" "name: ci\r\n" "$control"
bad "a tab" ci.yml "run: echo done" "run:\techo done" "$unread"
bad "a second document" ci.yml "- run: echo done" "- run: echo done\n---\non: workflow_run" "$unread"
bad "a key in upper case" ci.yml "- run: echo done" "- Uses: a/b@main" "in lower case"

echo
if [[ "$FAILED" -gt 0 ]]; then
	printf '%d passed, %d failed\n' "$PASS" "$FAILED" >&2
	exit 1
fi
printf 'all %d checks passed\n' "$PASS"
