#!/usr/bin/env bash
# Tests for install.sh and scripts/render-homebrew-formula.sh against a local
# fake release server. Needs python3; the formula syntax check needs ruby
# (skipped with a notice when ruby is missing, unless REQUIRE_RUBY=1).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALL_SH="$ROOT/install.sh"
RENDER="$ROOT/scripts/render-homebrew-formula.sh"

WORK="$(mktemp -d)"
SERVER_PID=""
cleanup() {
	# python3 may be a wrapper (e.g. a package-firewall shim): stop the real
	# server by the PID it recorded, then the wrapper.
	if [[ -s "$WORK/server.pid" ]]; then
		kill "$(cat "$WORK/server.pid")" 2>/dev/null || true
	fi
	if [[ -n "$SERVER_PID" ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
		wait "$SERVER_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PASS=0
pass() {
	PASS=$((PASS + 1))
	printf 'ok   %s\n' "$1"
}
fail() {
	printf 'FAIL %s\n' "$1" >&2
	if [[ -n "${2:-}" && -f "$2" ]]; then
		sed 's/^/     | /' "$2" >&2
	fi
	exit 1
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

TARGETS=(aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu)

# make_release TAG [MODE]; MODE: good (default), badsum, nosum, dupsum, badbin (binary fails to run)
make_release() {
	local tag="$1" mode="${2:-good}" version="${1#v}"
	local dir="$WORK/srv/releases/download/$tag"
	mkdir -p "$dir"
	local t
	for t in "${TARGETS[@]}"; do
		local name="pill-link-${tag}-${t}"
		local stage="$WORK/stage/$tag/$name"
		mkdir -p "$stage"
		if [[ "$mode" == badbin ]]; then
			printf '#!/bin/sh\necho "broken build" >&2\nexit 1\n' >"$stage/pill-link"
		else
			cat >"$stage/pill-link" <<EOF
#!/bin/sh
if [ "\${1:-}" = version ]; then echo "pill-link ${version}"; exit 0; fi
echo "fake pill-link" >&2; exit 2
EOF
		fi
		chmod 0755 "$stage/pill-link"
		printf '# example %s\nPILL_LINK_LISTEN=127.0.0.1:8080\n' "$tag" >"$stage/pill-link.env.example"
		printf 'readme\n' >"$stage/README.md"
		printf 'license\n' >"$stage/LICENSE"
		printf 'notices\n' >"$stage/THIRD_PARTY_NOTICES.md"
		tar -C "$WORK/stage/$tag" -czf "$dir/$name.tar.gz" "$name"
	done
	(
		cd "$dir"
		for f in pill-link-*.tar.gz; do
			printf '%s  %s\n' "$(sha256 "$f")" "$f"
		done
	) | LC_ALL=C sort -k2 >"$dir/SHA256SUMS.txt"
	case "$mode" in
	badsum)
		awk '{print "0000000000000000000000000000000000000000000000000000000000000000  " $2}' \
			"$dir/SHA256SUMS.txt" >"$dir/SHA256SUMS.tmp"
		mv "$dir/SHA256SUMS.tmp" "$dir/SHA256SUMS.txt"
		;;
	nosum)
		: >"$dir/SHA256SUMS.txt"
		;;
	dupsum)
		# Every archive listed twice: the installer must refuse, not pick one.
		cp "$dir/SHA256SUMS.txt" "$dir/SHA256SUMS.tmp"
		cat "$dir/SHA256SUMS.tmp" >>"$dir/SHA256SUMS.txt"
		rm -f "$dir/SHA256SUMS.tmp"
		;;
	esac
}

make_release v9.8.7
make_release v9.8.8 badsum
make_release v9.8.9 nosum
make_release v10.0.0-rc.1
make_release v9.9.0 badbin
make_release v9.9.1 dupsum

# --- fake GitHub release server ---------------------------------------------
mkdir -p "$WORK/py"
cat >"$WORK/py/server.py" <<'PY'
import functools, http.server, os, sys, threading

root, port_file, pid_file = sys.argv[1], sys.argv[2], sys.argv[3]
with open(pid_file, "w") as f:
    f.write(str(os.getpid()))

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.rstrip("/") == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/releases/tag/v9.8.7")
            self.end_headers()
            return
        if self.path.startswith("/releases/tag/"):
            body = b"release page"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def log_message(self, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=root))
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
threading.Timer(600, srv.shutdown).start()  # never outlive the test run
srv.serve_forever()
PY
python3 -I "$WORK/py/server.py" "$WORK/srv" "$WORK/port" "$WORK/server.pid" >/dev/null 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
	[[ -s "$WORK/port" ]] && break
	sleep 0.1
done
[[ -s "$WORK/port" ]] || fail "fake release server did not start"
PORT="$(cat "$WORK/port")"
BASE="http://127.0.0.1:${PORT}/releases/download"

# run_install NAME [args...]: isolated HOME, no PILL_LINK_* from the caller.
run_install() {
	local name="$1"
	shift
	local home="$WORK/home-$name"
	mkdir -p "$home"
	env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:${EXTRA_PATH:-}" HOME="$home" \
		PILL_LINK_BASE_URL="$BASE" "$@"
}

# 1. Latest release (redirect), default install dir, PATH hint, example config.
LOG="$WORK/log1"
if ! run_install latest sh "$INSTALL_SH" >"$LOG" 2>&1; then fail "install latest" "$LOG"; fi
H="$WORK/home-latest"
[[ -x "$H/.local/bin/pill-link" ]] || fail "binary installed in ~/.local/bin" "$LOG"
[[ "$("$H/.local/bin/pill-link" version)" == "pill-link 9.8.7" ]] || fail "latest resolved to v9.8.7" "$LOG"
grep -q "checksum verified" "$LOG" || fail "checksum verified message" "$LOG"
HBIN="$(cd "$H/.local/bin" && pwd -P)" # the installer prints the physical path
grep -q "export PATH=\"$HBIN:\$PATH\"" "$LOG" || fail "PATH hint printed" "$LOG"
grep -q "Settings: $H/.config/pill-link/pill-link.env" "$LOG" || fail "next steps name the settings file" "$LOG"
grep -q "service install --public-url https://relay.example.com" "$LOG" || fail "next steps show service install" "$LOG"
grep -q "# example v9.8.7" "$H/.config/pill-link/pill-link.env.example" || fail "example settings copied" "$LOG"
[[ ! -e "$H/.config/pill-link/pill-link.env" ]] || fail "no pill-link.env created" "$LOG"
[[ "$(stat -c '%a' "$H/.config/pill-link" 2>/dev/null || stat -f '%Lp' "$H/.config/pill-link")" == "700" ]] ||
	fail "settings directory is private (0700)" "$LOG"
if find "$H/.local/bin" -name '.pill-link.tmp*' | grep -q .; then fail "temp file left behind" "$LOG"; fi
[[ "$(stat -c '%a' "$H/.local/bin/pill-link" 2>/dev/null || stat -f '%Lp' "$H/.local/bin/pill-link")" == "755" ]] ||
	fail "binary mode 0755" "$LOG"
pass "latest release via redirect, default dir, PATH hint, example config"

# 2. --version and --dir flags; existing pill-link.env preserved; dir on PATH -> no hint.
H="$WORK/home-flags"
mkdir -p "$H/.config/pill-link" "$WORK/bin-flags"
printf 'keep me\n' >"$H/.config/pill-link/pill-link.env"
LOG="$WORK/log2"
if ! EXTRA_PATH="$WORK/bin-flags" run_install flags sh "$INSTALL_SH" --version v10.0.0-rc.1 --dir "$WORK/bin-flags" >"$LOG" 2>&1; then
	fail "install --version --dir" "$LOG"
fi
[[ "$("$WORK/bin-flags/pill-link" version)" == "pill-link 10.0.0-rc.1" ]] || fail "--version honoured" "$LOG"
[[ "$(cat "$H/.config/pill-link/pill-link.env")" == "keep me" ]] || fail "existing settings preserved" "$LOG"
grep -q "# example v10.0.0-rc.1" "$H/.config/pill-link/pill-link.env.example" || fail "example refreshed" "$LOG"
if grep -q "export PATH" "$LOG"; then fail "no PATH hint when dir is on PATH" "$LOG"; fi
pass "--version/--dir, existing pill-link.env preserved, no PATH hint"

# 3. Env vars, XDG_CONFIG_HOME, version without the v prefix, upgrade in place.
LOG="$WORK/log3"
if ! run_install flags env PILL_LINK_VERSION=9.8.7 PILL_LINK_INSTALL_DIR="$WORK/bin-flags" \
	XDG_CONFIG_HOME="$WORK/xdg" sh "$INSTALL_SH" >"$LOG" 2>&1; then
	fail "install via env vars" "$LOG"
fi
[[ "$("$WORK/bin-flags/pill-link" version)" == "pill-link 9.8.7" ]] || fail "replaced in place" "$LOG"
[[ -f "$WORK/xdg/pill-link/pill-link.env.example" ]] || fail "XDG_CONFIG_HOME used" "$LOG"
pass "env vars, XDG_CONFIG_HOME, bare version, in-place upgrade"

# 3b. A binary that fails to run is never moved into place: the existing
#     working install stays.
LOG="$WORK/log3b"
if ! run_install keep sh "$INSTALL_SH" --version v9.8.7 --dir "$WORK/bin-keep" >"$LOG" 2>&1; then
	fail "install v9.8.7 before the broken upgrade" "$LOG"
fi
if run_install keep sh "$INSTALL_SH" --version v9.9.0 --dir "$WORK/bin-keep" >"$LOG" 2>&1; then
	fail "a binary that fails to run must not install" "$LOG"
fi
grep -q "failed to run (existing install left untouched)" "$LOG" || fail "smoke failure reported" "$LOG"
[[ "$("$WORK/bin-keep/pill-link" version)" == "pill-link 9.8.7" ]] || fail "existing binary kept" "$LOG"
if find "$WORK/bin-keep" -name '.pill-link.tmp*' | grep -q .; then fail "temp file left behind" "$LOG"; fi
pass "broken download is smoke-tested before mv and leaves the existing binary intact"

# 3c. Another pill-link earlier on PATH (e.g. Homebrew): a notice names it.
mkdir -p "$WORK/shadow" "$WORK/bin-shadowed"
printf '#!/bin/sh\necho "pill-link 0.0.1"\n' >"$WORK/shadow/pill-link"
chmod 0755 "$WORK/shadow/pill-link"
LOG="$WORK/log3c"
if ! EXTRA_PATH="$WORK/shadow:$WORK/bin-shadowed" run_install shadow sh "$INSTALL_SH" --version v9.8.7 \
	--dir "$WORK/bin-shadowed" >"$LOG" 2>&1; then
	fail "install with a shadowing pill-link" "$LOG"
fi
grep -q "another pill-link comes first on your PATH: $WORK/shadow/pill-link" "$LOG" || fail "shadow notice" "$LOG"
if grep -q "export PATH" "$LOG"; then fail "no PATH hint when the dir is on PATH" "$LOG"; fi
pass "notice when another pill-link comes first on PATH"

# 3d. A truncated download (`curl | sh` cut off) runs nothing: main is called
#     only on the last line.
total="$(wc -c <"$INSTALL_SH")"
for cut in $((total / 4)) $((total / 2)) $((total - 2)); do
	head -c "$cut" "$INSTALL_SH" >"$WORK/truncated.sh"
	run_install trunc sh "$WORK/truncated.sh" --version v9.8.7 --dir "$WORK/bin-trunc" >"$WORK/log3d" 2>&1 || true
	[[ ! -e "$WORK/bin-trunc" ]] || fail "truncated installer (${cut} bytes) must not install" "$WORK/log3d"
done
pass "truncated installer runs nothing"

# 4. Checksum mismatch: fails closed, installs nothing.
LOG="$WORK/log4"
if run_install badsum sh "$INSTALL_SH" --version v9.8.8 --dir "$WORK/bin-badsum" >"$LOG" 2>&1; then
	fail "bad checksum must fail" "$LOG"
fi
grep -q "checksum mismatch" "$LOG" || fail "checksum mismatch reported" "$LOG"
[[ ! -e "$WORK/bin-badsum/pill-link" ]] || fail "nothing installed on bad checksum" "$LOG"
pass "checksum mismatch rejected"

# 5. Missing checksum entry: fails closed.
LOG="$WORK/log5"
if run_install nosum sh "$INSTALL_SH" --version v9.8.9 --dir "$WORK/bin-nosum" >"$LOG" 2>&1; then
	fail "missing checksum must fail" "$LOG"
fi
grep -q "no entry for" "$LOG" || fail "missing entry reported" "$LOG"
[[ ! -e "$WORK/bin-nosum/pill-link" ]] || fail "nothing installed without checksum" "$LOG"
pass "missing checksum entry rejected"

# 5b. Two entries for the archive: fails closed with its own message.
LOG="$WORK/log5b"
if run_install dupsum sh "$INSTALL_SH" --version v9.9.1 --dir "$WORK/bin-dupsum" >"$LOG" 2>&1; then
	fail "duplicate checksum entries must fail" "$LOG"
fi
grep -q "has more than one entry for" "$LOG" || fail "duplicate entry reported as such" "$LOG"
if grep -q "checksum mismatch" "$LOG"; then fail "duplicate entry is not reported as a mismatch" "$LOG"; fi
[[ ! -e "$WORK/bin-dupsum/pill-link" ]] || fail "nothing installed with duplicate checksums" "$LOG"
pass "duplicate checksum entries rejected"

# 5c. A relative XDG_CONFIG_HOME is ignored (the XDG spec; pill-link service
#     does the same): the example goes to ~/.config/pill-link.
LOG="$WORK/log5c"
if ! (cd "$WORK" && run_install relxdg env XDG_CONFIG_HOME=relative/xdg sh "$INSTALL_SH" --version v9.8.7 \
	--dir "$WORK/bin-relxdg") >"$LOG" 2>&1; then
	fail "install with a relative XDG_CONFIG_HOME" "$LOG"
fi
[[ -f "$WORK/home-relxdg/.config/pill-link/pill-link.env.example" ]] || fail "relative XDG_CONFIG_HOME ignored" "$LOG"
if find "$WORK" -path '*relative/xdg*' | grep -q .; then fail "nothing written under the relative XDG_CONFIG_HOME" "$LOG"; fi
pass "relative XDG_CONFIG_HOME ignored"

# 6. Invalid version, unknown release, unknown option, --help.
LOG="$WORK/log6"
if run_install bad sh "$INSTALL_SH" --version 'v1.2;rm -rf /' >"$LOG" 2>&1; then fail "invalid version must fail" "$LOG"; fi
grep -q "invalid version" "$LOG" || fail "invalid version reported" "$LOG"
if run_install bad sh "$INSTALL_SH" --version v1.2.3 --dir "$WORK/bin-missing" >"$LOG" 2>&1; then fail "missing release must fail" "$LOG"; fi
grep -q "download failed" "$LOG" || fail "download failure reported" "$LOG"
if run_install bad sh "$INSTALL_SH" --bogus >"$LOG" 2>&1; then fail "unknown option must fail" "$LOG"; fi
run_install bad sh "$INSTALL_SH" --help >"$LOG" 2>&1 || fail "--help exits 0" "$LOG"
grep -q "Usage: install.sh" "$LOG" || fail "--help prints usage" "$LOG"
pass "invalid version, missing release, unknown option, --help"

# 7. wget fallback (when wget is available): hide curl behind a PATH without it.
if command -v wget >/dev/null 2>&1; then
	SHIM="$WORK/nocurl"
	mkdir -p "$SHIM"
	for tool in sh awk sed grep tr tar gzip mktemp mkdir cp chmod mv rm uname head tail cat dirname \
		basename ls sort id sha256sum shasum openssl getconf ldd wget xattr sysctl perl env; do
		p="$(command -v "$tool" 2>/dev/null || true)"
		[[ -n "$p" && "$p" == /* ]] && ln -sf "$p" "$SHIM/$tool"
	done
	LOG="$WORK/log7"
	if ! env -i PATH="$SHIM" HOME="$WORK/home-wget" PILL_LINK_BASE_URL="$BASE" \
		"$SHIM/sh" "$INSTALL_SH" --dir "$WORK/bin-wget" >"$LOG" 2>&1; then
		fail "install with wget" "$LOG"
	fi
	[[ "$("$WORK/bin-wget/pill-link" version)" == "pill-link 9.8.7" ]] || fail "wget latest resolution" "$LOG"
	pass "wget fallback (latest via redirect)"
else
	printf 'skip wget fallback (wget not installed)\n'
fi

# --- Homebrew formula -------------------------------------------------------
SUMS="$WORK/srv/releases/download/v9.8.7/SHA256SUMS.txt"
FORMULA="$WORK/Formula/pill-link.rb"
LOG="$WORK/log-f1"
"$RENDER" --version v9.8.7 --checksums "$SUMS" --output "$FORMULA" >"$LOG" 2>&1 || fail "render formula" "$LOG"
grep -q '^class PillLink < Formula$' "$FORMULA" || fail "formula class" "$FORMULA"
grep -q '^  version "9.8.7"$' "$FORMULA" || fail "formula version" "$FORMULA"
for t in "${TARGETS[@]}"; do
	asset="pill-link-v9.8.7-${t}.tar.gz"
	grep -q "url \"https://github.com/pill-tech/pill-link/releases/download/v9.8.7/${asset}\"" "$FORMULA" ||
		fail "formula url for $t" "$FORMULA"
	sum="$(awk -v f="$asset" '$2 == f {print $1}' "$SUMS")"
	grep -q "sha256 \"${sum}\"" "$FORMULA" || fail "formula sha256 for $t" "$FORMULA"
done
if grep -q '@[A-Z_]*@' "$FORMULA"; then fail "unreplaced placeholder" "$FORMULA"; fi
grep -q 'pkgetc.install "pill-link.env"' "$FORMULA" || fail "formula installs etc/pill-link/pill-link.env" "$FORMULA"
grep -q "set -a; . '#{etc}/pill-link/pill-link.env'; set +a; exec '#{opt_bin}/pill-link'" "$FORMULA" ||
	fail "brew service loads the env file and execs the relay" "$FORMULA"
grep -q 'shell_output("#{bin}/pill-link version")' "$FORMULA" || fail "formula test runs pill-link version" "$FORMULA"
"$RENDER" --version 9.8.7 --checksums "$SUMS" --repo acme/relay-fork | grep -q 'homepage "https://github.com/acme/relay-fork"' ||
	fail "--repo and stdout output"
if command -v ruby >/dev/null 2>&1; then
	ruby -c "$FORMULA" >"$LOG" 2>&1 || fail "ruby -c formula" "$LOG"
	pass "formula renders with all four targets and passes ruby -c"
elif [[ "${REQUIRE_RUBY:-0}" == 1 ]]; then
	fail "ruby is required (REQUIRE_RUBY=1)"
else
	pass "formula renders with all four targets (ruby missing: syntax check skipped)"
fi

# Formula failure cases.
grep -v 'x86_64-apple-darwin' "$SUMS" >"$WORK/sums-missing"
printf '%s\n' "$(head -n 1 "$SUMS")" >>"$WORK/sums-dup"
cat "$SUMS" >>"$WORK/sums-dup"
for bad in \
	"--version 9.8 --checksums $SUMS" \
	"--version v9.8.7 --checksums $WORK/sums-missing" \
	"--version v9.8.7 --checksums $WORK/sums-dup" \
	"--version v9.8.7 --checksums $WORK/does-not-exist" \
	"--version v9.8.7 --checksums $SUMS --repo not-a-repo" \
	"--version v9.8.7"; do
	# shellcheck disable=SC2086 # word splitting of the test arguments is intended
	if "$RENDER" $bad >/dev/null 2>&1; then fail "render must fail: $bad"; fi
done
# Uppercase hex is rejected (names keep their case so the entry is found).
awk '{ printf "%s  %s\n", toupper($1), $2 }' "$SUMS" >"$WORK/sums-upper"
if "$RENDER" --version v9.8.7 --checksums "$WORK/sums-upper" >/dev/null 2>&1; then fail "uppercase hex must fail"; fi
pass "formula rejects bad version, missing/duplicate/uppercase checksums, bad repo"

# --- shipped files --------------------------------------------------------
# install.sh is POSIX sh: every shell it may meet parses it.
for shell in sh dash bash; do
	if command -v "$shell" >/dev/null 2>&1; then
		"$shell" -n "$INSTALL_SH" || fail "$shell -n install.sh"
	fi
done
if command -v shellcheck >/dev/null 2>&1; then
	shellcheck -s sh "$INSTALL_SH" "$RENDER" || fail "shellcheck install.sh and render-homebrew-formula.sh"
fi
# pill-link.env.example is read by systemd, a POSIX shell and Homebrew's
# service alike: only comments, blank lines and bare KEY=value lines.
EXAMPLE="$ROOT/pill-link.env.example"
if grep -Ev '^(#.*|[A-Z_][A-Z0-9_]*=[A-Za-z0-9._:/@%+,=-]*|)$' "$EXAMPLE"; then
	fail "pill-link.env.example has a line other than a comment or a bare KEY=value"
fi
grep -q '^PILL_LINK_LISTEN=127.0.0.1:8080$' "$EXAMPLE" || fail "example listens on loopback"
grep -q '^PILL_LINK_APP_URL=https://app.pill.link$' "$EXAMPLE" || fail "example sends pairing links to app.pill.link"
# The example must start the relay as it is (loopback needs no public URL).
(
	set -a
	# shellcheck disable=SC1090
	. "$EXAMPLE"
	set +a
	[[ "$PILL_LINK_LISTEN" == 127.0.0.1:8080 && -z "${PILL_LINK_PUBLIC_URL:-}" ]]
) || fail "pill-link.env.example sources cleanly in a shell"
pass "install.sh parses in every shell; pill-link.env.example is plain KEY=value"

# THIRD_PARTY_NOTICES.md names every crate (and version) the relay is built from.
if command -v cargo >/dev/null 2>&1 && [[ -f "$ROOT/Cargo.lock" ]]; then
	(cd "$ROOT" && cargo tree -p pill-link-server -e normal --target all --prefix none \
		--format '{p}' --locked 2>/dev/null) | sed 's/ (.*//' | sort -u >"$WORK/crates" ||
		fail "cargo tree for the notices check"
	[[ -s "$WORK/crates" ]] || fail "cargo tree listed no crates"
	missing=0
	while read -r crate version; do
		case "$crate" in pill-link-*) continue ;; esac
		if ! grep -q "^| \[\`$crate\`\](.*) | ${version#v} |" "$ROOT/THIRD_PARTY_NOTICES.md"; then
			printf 'THIRD_PARTY_NOTICES.md lacks %s %s\n' "$crate" "$version" >&2
			missing=1
		fi
	done <"$WORK/crates"
	[[ "$missing" == 0 ]] || fail "THIRD_PARTY_NOTICES.md is out of date with Cargo.lock"
	pass "THIRD_PARTY_NOTICES.md lists every crate in Cargo.lock's build of pill-link"
else
	printf 'skip notices check (cargo not installed)\n'
fi

# --- the real binary's service and version commands (PILL_LINK_BIN) ---------
if [[ -n "${PILL_LINK_BIN:-}" ]]; then
	BIN="$PILL_LINK_BIN"
	VERSION_OUT="$("$BIN" version)"
	[[ "$VERSION_OUT" == "$("$BIN" --version)" && "$VERSION_OUT" == "$("$BIN" -V)" ]] ||
		fail "version, --version and -V agree"
	[[ "$VERSION_OUT" =~ ^pill-link\ [0-9]+\.[0-9]+\.[0-9]+ ]] || fail "version output: $VERSION_OUT"
	"$BIN" --help | grep -q 'pill-link service' || fail "--help mentions service"
	"$BIN" service --help | grep -q -- '--public-url' || fail "service --help lists --public-url"
	if "$BIN" service frobnicate >/dev/null 2>&1; then fail "unknown service command must fail"; fi

	SH="$WORK/svc-home"
	mkdir -p "$SH"
	UNIT="$WORK/unit-linux"
	env -i PATH="$PATH" HOME="$SH" "$BIN" service print --target linux --binary "/opt/pill link/pill-link" >"$UNIT" ||
		fail "service print --target linux" "$UNIT"
	grep -qx 'ExecStart="/opt/pill link/pill-link"' "$UNIT" || fail "unit ExecStart" "$UNIT"
	grep -qx "EnvironmentFile=$SH/.config/pill-link/pill-link.env" "$UNIT" || fail "unit EnvironmentFile" "$UNIT"
	grep -qx 'Restart=on-failure' "$UNIT" || fail "unit restarts on failure" "$UNIT"
	env -i PATH="$PATH" HOME="$SH" XDG_CONFIG_HOME="$WORK/svc-xdg" "$BIN" service print --target macos \
		--binary /opt/pl/pill-link >"$UNIT" || fail "service print --target macos" "$UNIT"
	grep -q '<string>com.pill.pill-link</string>' "$UNIT" || fail "plist label" "$UNIT"
	grep -q "set -a; . &apos;$WORK/svc-xdg/pill-link/pill-link.env&apos;; set +a; exec &apos;/opt/pl/pill-link&apos;" "$UNIT" ||
		fail "plist sources the XDG env file" "$UNIT"
	if command -v plutil >/dev/null 2>&1; then
		plutil -lint "$UNIT" >/dev/null || fail "plutil -lint" "$UNIT"
	elif command -v python3 >/dev/null 2>&1; then
		python3 -I -c 'import plistlib, sys; d = plistlib.load(open(sys.argv[1], "rb")); assert d["KeepAlive"] is True' "$UNIT" ||
			fail "plist parses" "$UNIT"
	fi
	# A file nothing created: print writes nothing.
	[[ ! -e "$SH/.config/pill-link" && ! -e "$WORK/svc-xdg" ]] || fail "service print wrote files"

	# install --no-load on this OS: the env file and the unit, nothing loaded.
	case "$(uname -s)" in
	Linux) UNIT_PATH="$SH/.config/systemd/user/pill-link.service" ;;
	Darwin) UNIT_PATH="$SH/Library/LaunchAgents/com.pill.pill-link.plist" ;;
	*) UNIT_PATH="" ;;
	esac
	if [[ -n "$UNIT_PATH" ]]; then
		LOG="$WORK/log-svc"
		if env -i PATH="$PATH" HOME="$SH" "$BIN" service install --no-load --listen 0.0.0.0:8080 >"$LOG" 2>&1; then
			fail "install beyond loopback without a public URL must fail" "$LOG"
		fi
		grep -q 'PILL_LINK_PUBLIC_URL' "$LOG" || fail "the refusal names PILL_LINK_PUBLIC_URL" "$LOG"
		[[ ! -e "$SH/.config/pill-link/pill-link.env" && ! -e "$UNIT_PATH" ]] || fail "a refused install writes nothing" "$LOG"
		env -i PATH="$PATH" HOME="$SH" "$BIN" service install --no-load --listen 0.0.0.0:8080 \
			--public-url https://relay.example.com >"$LOG" 2>&1 || fail "service install --no-load" "$LOG"
		ENV_FILE="$SH/.config/pill-link/pill-link.env"
		grep -qx 'PILL_LINK_LISTEN=0.0.0.0:8080' "$ENV_FILE" || fail "env file listen" "$ENV_FILE"
		grep -qx 'PILL_LINK_PUBLIC_URL=https://relay.example.com' "$ENV_FILE" || fail "env file public URL" "$ENV_FILE"
		grep -qx 'PILL_LINK_APP_URL=https://app.pill.link' "$ENV_FILE" || fail "env file app URL" "$ENV_FILE"
		[[ "$(stat -c '%a' "$ENV_FILE" 2>/dev/null || stat -f '%Lp' "$ENV_FILE")" == "600" ]] || fail "env file mode 0600"
		[[ -s "$UNIT_PATH" ]] || fail "unit written" "$LOG"
		grep -q 'not loaded (--no-load)' "$LOG" || fail "--no-load reported" "$LOG"
		# A second install changes only what it is told to, and keeps hand edits.
		printf 'PILL_LINK_METRICS_TOKEN=a-long-enough-token-123\n' >>"$ENV_FILE"
		env -i PATH="$PATH" HOME="$SH" "$BIN" service install --no-load --app-url https://app.example.com >"$LOG" 2>&1 ||
			fail "second service install" "$LOG"
		grep -qx 'PILL_LINK_APP_URL=https://app.example.com' "$ENV_FILE" || fail "app URL updated" "$ENV_FILE"
		grep -qx 'PILL_LINK_METRICS_TOKEN=a-long-enough-token-123' "$ENV_FILE" || fail "hand edit kept" "$ENV_FILE"
		grep -qx 'PILL_LINK_PUBLIC_URL=https://relay.example.com' "$ENV_FILE" || fail "public URL kept" "$ENV_FILE"
		# The relay starts on exactly these settings, as the service would load
		# them (on a free loopback port), and is still running a moment later.
		(
			set -a
			# shellcheck disable=SC1090
			. "$ENV_FILE"
			set +a
			PILL_LINK_LISTEN=127.0.0.1:0 "$BIN" >"$WORK/relay.log" 2>&1 &
			pid=$!
			sleep 1
			alive=0
			kill -0 "$pid" 2>/dev/null && alive=1
			kill "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
			[[ "$alive" == 1 ]]
		) || fail "the relay starts from the installed env file" "$WORK/relay.log"
		pass "pill-link version/service: print for both targets, install --no-load, env file kept and checked"
	fi
else
	printf 'skip real-binary service checks (set PILL_LINK_BIN to a built pill-link)\n'
fi

printf '\n%d packaging checks passed\n' "$PASS"
