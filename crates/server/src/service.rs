//! `pill-link service`: run the relay as a per-user background service.
//!
//! - macOS: a launchd agent, `~/Library/LaunchAgents/com.pill.pill-link.plist`
//!   (`RunAtLoad`, `KeepAlive`, `ThrottleInterval = 10`), logging to
//!   `~/Library/Logs/pill-link/pill-link.log`.
//! - Linux: a systemd user unit, `~/.config/systemd/user/pill-link.service`
//!   (`Restart=on-failure`, `RestartSec=5`), logging to the journal.
//!
//! Both read their settings from one env file, `~/.config/pill-link/pill-link.env`
//! by default (`$XDG_CONFIG_HOME/pill-link/pill-link.env` when set), so
//! `PILL_LINK_PUBLIC_URL`, `PILL_LINK_LISTEN`, `PILL_LINK_APP_URL` and the rest
//! survive restarts and upgrades. The file is written in the subset of syntax
//! that systemd's `EnvironmentFile=` and a POSIX shell (`set -a; . file`, how
//! the launchd agent loads it) read the same way.
//!
//! Rendering is pure, and tested for both targets on any OS; only `install`,
//! `uninstall` and `status` touch the user's service manager.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};

use pill_link_server::Config;

/// launchd label of the macOS agent.
pub const LAUNCHD_LABEL: &str = "com.pill.pill-link";
/// systemd user unit name on Linux.
pub const SYSTEMD_UNIT: &str = "pill-link.service";
/// Where `/pair/{hub_id}` sends browsers unless told otherwise.
pub const DEFAULT_APP_URL: &str = "https://app.pill.link";
/// What a new env file listens on: loopback, so the relay is only reached
/// through the TLS proxy in front of it, and needs no public URL to start.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
/// Where `status` looks for a relay whose settings it cannot read.
const DEFAULT_PROBE: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 8080);

/// The settings `service install` writes into the env file, in this order.
const MANAGED_KEYS: [&str; 3] = ["PILL_LINK_LISTEN", "PILL_LINK_PUBLIC_URL", "PILL_LINK_APP_URL"];

pub const HELP: &str = "\
pill-link service: run the relay in the background (launchd on macOS, systemd --user on Linux)

USAGE:
    pill-link service install [OPTIONS]   write the env file and unit, then load and start it
    pill-link service status              unit file, service manager state and /healthz
    pill-link service uninstall           stop and remove the unit (the env file is kept)
    pill-link service print [OPTIONS]     print the unit for this machine without writing anything

OPTIONS (install and print):
    --env-file PATH     settings file (default ~/.config/pill-link/pill-link.env)
    --listen ADDR       sets PILL_LINK_LISTEN in the env file (a new file gets 127.0.0.1:8080)
    --public-url URL    sets PILL_LINK_PUBLIC_URL, the origin hubs dial, e.g. https://relay.example.com
    --app-url URL       sets PILL_LINK_APP_URL (a new file gets https://app.pill.link)
    --binary PATH       the pill-link to run (default: this one)
    --log PATH          log file (default ~/Library/Logs/pill-link/pill-link.log on macOS,
                        the journal on Linux)
    --no-load           install: write the files but do not load the service
    --target macos|linux  print: render for another OS

Any other setting (see `pill-link --help`) goes in the env file as KEY=value;
run `pill-link service install` again, or restart the service, to apply it.
";

/// Service manager to render for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// launchd agent (macOS).
    Macos,
    /// systemd user unit (Linux).
    Linux,
}

impl Target {
    /// The service manager of the running OS, if supported.
    pub fn host() -> Option<Target> {
        if cfg!(target_os = "macos") {
            Some(Target::Macos)
        } else if cfg!(target_os = "linux") {
            Some(Target::Linux)
        } else {
            None
        }
    }

    fn parse(s: &str) -> Result<Target, String> {
        match s {
            "macos" | "darwin" | "launchd" => Ok(Target::Macos),
            "linux" | "systemd" => Ok(Target::Linux),
            other => Err(format!("--target: expected macos or linux, got {other:?}")),
        }
    }

    /// Where the unit file lives under `home`.
    pub fn unit_path(self, home: &Path) -> PathBuf {
        match self {
            Target::Macos => home.join("Library/LaunchAgents").join(format!("{LAUNCHD_LABEL}.plist")),
            Target::Linux => home.join(".config/systemd/user").join(SYSTEMD_UNIT),
        }
    }
}

/// Everything a unit file needs. All paths are absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSpec {
    /// The `pill-link` binary.
    pub binary: PathBuf,
    /// `KEY=value` lines loaded into the relay's environment.
    pub env_file: PathBuf,
    /// The service's working directory (the env file's directory).
    pub working_dir: PathBuf,
    /// Log file (stdout and stderr). `None` on Linux means the journal.
    pub log_path: Option<PathBuf>,
}

impl UnitSpec {
    /// Refuses values a unit file cannot carry safely: a newline or carriage
    /// return in any path would start a new directive, and a NUL cannot be
    /// passed to a process at all.
    pub fn validate(&self) -> Result<(), String> {
        let mut fields = vec![
            ("binary", &self.binary),
            ("env file", &self.env_file),
            ("working directory", &self.working_dir),
        ];
        if let Some(log) = &self.log_path {
            fields.push(("log path", log));
        }
        for (what, path) in fields {
            let text = path.to_string_lossy();
            if text.contains(['\n', '\r', '\0']) {
                return Err(format!(
                    "the {what} contains a line break, which a service unit cannot hold: {text:?}"
                ));
            }
            if !path.is_absolute() {
                return Err(format!("the {what} must be an absolute path: {text:?}"));
            }
        }
        Ok(())
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// POSIX shell single-quoting.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn display(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// launchd property list for `spec`. launchd has no `EnvironmentFile`, so a
/// shell sources the env file (exporting every assignment) and then `exec`s
/// the relay, which keeps the relay as the process launchd watches.
pub fn render_launchd(spec: &UnitSpec) -> String {
    let s = |v: &str| format!("<string>{}</string>", xml_escape(v));
    let script = format!(
        "set -a; . {}; set +a; exec {}",
        sh_quote(&display(&spec.env_file)),
        sh_quote(&display(&spec.binary))
    );
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    x.push_str("<plist version=\"1.0\">\n<dict>\n");
    let _ = writeln!(x, "  <key>Label</key>\n  {}", s(LAUNCHD_LABEL));
    x.push_str("  <key>ProgramArguments</key>\n  <array>\n");
    for arg in ["/bin/sh", "-c", &script] {
        let _ = writeln!(x, "    {}", s(arg));
    }
    x.push_str("  </array>\n");
    let _ = writeln!(x, "  <key>WorkingDirectory</key>\n  {}", s(&display(&spec.working_dir)));
    x.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
    x.push_str("  <key>KeepAlive</key>\n  <true/>\n");
    x.push_str("  <key>ThrottleInterval</key>\n  <integer>10</integer>\n");
    x.push_str("  <key>ExitTimeOut</key>\n  <integer>15</integer>\n");
    x.push_str("  <key>ProcessType</key>\n  <string>Background</string>\n");
    if let Some(log) = &spec.log_path {
        let log = display(log);
        let _ = writeln!(x, "  <key>StandardOutPath</key>\n  {}", s(&log));
        let _ = writeln!(x, "  <key>StandardErrorPath</key>\n  {}", s(&log));
    }
    x.push_str("</dict>\n</plist>\n");
    x
}

/// A path for systemd settings that take the rest of the line as one path
/// (`WorkingDirectory=`, `EnvironmentFile=`, `StandardOutput=append:`): only
/// `%` specifiers need escaping; quotes would become part of the path.
fn systemd_path(s: &str) -> String {
    s.replace('%', "%%")
}

/// Quotes one systemd `ExecStart=` word (`$` is expanded there, so it is
/// doubled; `%` is a specifier, so it is doubled too).
fn systemd_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    if escaped.is_empty() || escaped.contains(|c: char| c.is_whitespace() || c == ';' || c == '\'') {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

/// systemd user unit for `spec`.
pub fn render_systemd(spec: &UnitSpec) -> String {
    let mut u = String::new();
    u.push_str("[Unit]\n");
    u.push_str("Description=pill-link (zero-knowledge relay for self-hosted Pill hubs)\n");
    u.push_str("Documentation=https://github.com/pill-tech/pill-link\n");
    u.push_str("After=network-online.target\n");
    u.push_str("Wants=network-online.target\n\n");
    u.push_str("[Service]\n");
    u.push_str("Type=simple\n");
    let _ = writeln!(u, "ExecStart={}", systemd_quote(&display(&spec.binary)));
    let _ = writeln!(u, "WorkingDirectory={}", systemd_path(&display(&spec.working_dir)));
    let _ = writeln!(u, "EnvironmentFile={}", systemd_path(&display(&spec.env_file)));
    u.push_str("Restart=on-failure\n");
    u.push_str("RestartSec=5\n");
    u.push_str("KillSignal=SIGTERM\n");
    u.push_str("TimeoutStopSec=15\n");
    u.push_str("NoNewPrivileges=true\n");
    if let Some(log) = &spec.log_path {
        let log = systemd_path(&display(log));
        let _ = writeln!(u, "StandardOutput=append:{log}");
        let _ = writeln!(u, "StandardError=append:{log}");
    }
    u.push_str("\n[Install]\nWantedBy=default.target\n");
    u
}

pub fn render(target: Target, spec: &UnitSpec) -> String {
    match target {
        Target::Macos => render_launchd(spec),
        Target::Linux => render_systemd(spec),
    }
}

// ------------------------------------------------------------------ env file

/// Whether `value` can be written bare: characters neither systemd nor a
/// shell treat specially.
fn env_bare(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-:/@%+,=[]".contains(&b))
}

/// One `KEY=value` line both systemd's `EnvironmentFile=` and a POSIX shell
/// read back as exactly `value`: bare when that is safe, else in double
/// quotes with `\`, `"`, `$` and `` ` `` escaped (the four characters both
/// treat specially there). Refuses line breaks and NULs, and keys that are
/// not shell variable names.
pub fn env_line(key: &str, value: &str) -> Result<String, String> {
    if !is_var_name(key) {
        return Err(format!("not a variable name: {key:?}"));
    }
    if value.contains(['\n', '\r', '\0']) {
        return Err(format!("{key}: a value cannot hold a line break"));
    }
    if env_bare(value) {
        return Ok(format!("{key}={value}"));
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        if matches!(c, '\\' | '"' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    Ok(format!("{key}=\"{quoted}\""))
}

/// Whether `key` is a shell variable name (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_var_name(key: &str) -> bool {
    key.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The key a line assigns, if it is a plain `KEY=…` assignment.
fn assigned_key(line: &str) -> Option<&str> {
    let (key, _) = line.trim().split_once('=')?;
    is_var_name(key).then_some(key)
}

/// One line's value, read the way both systemd's `EnvironmentFile=` and a
/// POSIX shell (`set -a; . file`) read it, or why the two would disagree.
fn env_value(raw: &str) -> Result<String, &'static str> {
    if let Some(inner) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = inner.chars();
        loop {
            match chars.next() {
                None => return Err("a double quote is never closed"),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some(n @ ('\\' | '"' | '$' | '`')) => out.push(n),
                    _ => return Err("a backslash in double quotes escapes only \\, \", $ or `"),
                },
                Some('$' | '`') => return Err("a shell would expand an unescaped $ or ` in double quotes"),
                Some(c) => out.push(c),
            }
        }
        if !chars.as_str().is_empty() {
            return Err("something follows the closing quote");
        }
        return Ok(out);
    }
    if let Some(inner) = raw.strip_prefix('\'') {
        let (value, rest) = inner.split_once('\'').ok_or("a single quote is never closed")?;
        if !rest.is_empty() {
            return Err("something follows the closing quote");
        }
        return Ok(value.to_owned());
    }
    if raw.contains(char::is_whitespace) {
        return Err("an unquoted value holds a space (a shell ends the value there, and reads ` #` as a comment)");
    }
    if raw.is_empty() || env_bare(raw) {
        return Ok(raw.to_owned());
    }
    Err("an unquoted value holds a character a shell treats specially; put the value in double quotes")
}

/// Reads an env file's assignments, refusing (with the line number) any
/// line systemd's `EnvironmentFile=` and a POSIX shell would read
/// differently: `export`, `;` comments, inline comments, unquoted spaces or
/// special characters, unclosed quotes, and lines that are not `KEY=value`.
/// Blank lines and `#` comment lines are skipped; a later assignment wins.
/// Errors never quote the value (it may be a token).
pub fn parse_env(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let refuse = |why: &str| format!("line {n}: {why}");
        if trimmed.starts_with(';') {
            return Err(refuse("`;` starts a comment for systemd but not for a shell; use `#`"));
        }
        if trimmed.starts_with("export ") || trimmed.starts_with("export\t") {
            return Err(refuse("systemd does not read `export KEY=value`; remove `export`"));
        }
        let Some((key, raw)) = trimmed.split_once('=') else {
            return Err(refuse("not a KEY=value line"));
        };
        if !is_var_name(key) {
            return Err(refuse(
                "not a KEY=value line (KEY is letters, digits and _, with no space before =)",
            ));
        }
        let value = env_value(raw).map_err(|why| refuse(&format!("{key}: {why}")))?;
        vars.insert(key.to_owned(), value);
    }
    Ok(vars)
}

/// `text` with each of `updates` set: an existing assignment of the key is
/// replaced in place (later duplicates are dropped, so the new value wins
/// for both readers), and a missing one is appended. Every other line,
/// comments included, is kept as it was.
pub fn update_env(text: &str, updates: &[(&str, &str)]) -> Result<String, String> {
    // A line the two readers disagree on is never rewritten or kept quietly.
    parse_env(text)?;
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    for (key, value) in updates {
        let new = env_line(key, value)?;
        let mut placed = false;
        lines.retain_mut(|line| {
            if line.trim_start().starts_with('#') || assigned_key(line) != Some(key) {
                return true;
            }
            if placed {
                return false;
            }
            *line = new.clone();
            placed = true;
            true
        });
        if !placed {
            lines.push(new);
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

/// The env file `service install` creates when there is none.
pub fn new_env_file(updates: &[(&str, &str)]) -> Result<String, String> {
    let header = "\
# pill-link settings, read by the background service (`pill-link service install`).
# One KEY=value per line; `pill-link --help` lists every setting. After editing,
# restart the service (`pill-link service install` again does it).
#
# PILL_LINK_PUBLIC_URL is the origin hubs dial, e.g. https://relay.example.com.
# Required when PILL_LINK_LISTEN is not a loopback address.
";
    update_env(header, updates)
}

/// The relay's settings as the service would see them: the env file's
/// assignments, and nothing from the calling shell (the service does not
/// inherit it).
pub fn check_env(vars: &BTreeMap<String, String>) -> Result<Config, String> {
    Config::from_lookup(|name| vars.get(name).cloned())
}

// ------------------------------------------------------------------ options

/// Command-line options of `install` and `print`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub env_file: Option<PathBuf>,
    pub listen: Option<String>,
    pub public_url: Option<String>,
    pub app_url: Option<String>,
    pub binary: Option<PathBuf>,
    pub log_path: Option<PathBuf>,
    pub no_load: bool,
    pub target: Option<Target>,
}

impl Options {
    /// The env file settings these options set, in file order.
    fn updates(&self) -> Vec<(&'static str, &str)> {
        let values = [
            self.listen.as_deref(),
            self.public_url.as_deref(),
            self.app_url.as_deref(),
        ];
        MANAGED_KEYS
            .iter()
            .zip(values)
            .filter_map(|(key, value)| value.map(|v| (*key, v)))
            .collect()
    }
}

/// A `service` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Install(Options),
    Print(Options),
    Status(Options),
    Uninstall,
    Help,
}

/// Parses the words after `pill-link service`.
pub fn parse_args(args: &[String]) -> Result<Action, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Ok(Action::Help);
    };
    let mut opts = Options::default();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg, None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            rest.get(i).cloned().ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--env-file" => opts.env_file = Some(PathBuf::from(value()?)),
            "--listen" => opts.listen = Some(value()?),
            "--public-url" => opts.public_url = Some(value()?),
            "--app-url" => opts.app_url = Some(value()?),
            "--binary" => opts.binary = Some(PathBuf::from(value()?)),
            "--log" => opts.log_path = Some(PathBuf::from(value()?)),
            "--target" => opts.target = Some(Target::parse(&value()?)?),
            "--no-load" if inline.is_none() => opts.no_load = true,
            "-h" | "--help" => return Ok(Action::Help),
            _ => {
                return Err(format!(
                    "service {sub}: unknown argument {arg:?}; see `pill-link service --help`"
                ));
            }
        }
        i += 1;
    }
    let only = |allowed: &[&str]| -> Result<(), String> {
        let used = [
            ("--env-file", opts.env_file.is_some()),
            ("--listen", opts.listen.is_some()),
            ("--public-url", opts.public_url.is_some()),
            ("--app-url", opts.app_url.is_some()),
            ("--binary", opts.binary.is_some()),
            ("--log", opts.log_path.is_some()),
            ("--no-load", opts.no_load),
            ("--target", opts.target.is_some()),
        ];
        match used.iter().find(|(name, set)| *set && !allowed.contains(name)) {
            Some((name, _)) => Err(format!("service {sub} does not take {name}")),
            None => Ok(()),
        }
    };
    const SPEC: [&str; 6] = [
        "--env-file",
        "--listen",
        "--public-url",
        "--app-url",
        "--binary",
        "--log",
    ];
    match sub.as_str() {
        "install" => {
            only(&[&SPEC[..], &["--no-load"]].concat())?;
            Ok(Action::Install(opts))
        }
        "print" => {
            only(&[&SPEC[..], &["--target"]].concat())?;
            Ok(Action::Print(opts))
        }
        "status" => {
            only(&["--env-file"])?;
            Ok(Action::Status(opts))
        }
        "uninstall" => {
            only(&[])?;
            Ok(Action::Uninstall)
        }
        "-h" | "--help" | "help" => Ok(Action::Help),
        other => Err(format!(
            "unknown service command {other:?}; see `pill-link service --help`"
        )),
    }
}

// ------------------------------------------------------------------ paths

/// Where the user's settings live: `$XDG_CONFIG_HOME/pill-link`, else
/// `~/.config/pill-link`.
pub fn config_dir(home: &Path, xdg_config_home: Option<&Path>) -> PathBuf {
    match xdg_config_home.filter(|p| p.is_absolute()) {
        Some(xdg) => xdg.join("pill-link"),
        None => home.join(".config/pill-link"),
    }
}

/// Default log file for `target`: launchd needs a file, systemd has the
/// journal.
pub fn default_log(target: Target, home: &Path) -> Option<PathBuf> {
    match target {
        Target::Macos => Some(home.join("Library/Logs/pill-link/pill-link.log")),
        Target::Linux => None,
    }
}

fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("resolving {}: {e}", p.display()))
}

fn home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_owned())
}

fn default_env_file(home: &Path) -> PathBuf {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    config_dir(home, xdg.as_deref()).join("pill-link.env")
}

/// Builds the unit spec for `target` from the options, with `home` for the
/// defaults.
pub fn build_spec(target: Target, opts: &Options, home: &Path, default_env: PathBuf) -> Result<UnitSpec, String> {
    let binary = match &opts.binary {
        Some(b) => absolute(b)?,
        None => std::env::current_exe().map_err(|e| format!("locating the pill-link binary: {e}"))?,
    };
    let env_file = match &opts.env_file {
        Some(e) => absolute(e)?,
        None => default_env,
    };
    let working_dir = env_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.to_path_buf());
    let log_path = match &opts.log_path {
        Some(l) => Some(absolute(l)?),
        None => default_log(target, home),
    };
    let spec = UnitSpec {
        binary,
        env_file,
        working_dir,
        log_path,
    };
    spec.validate()?;
    Ok(spec)
}

// ------------------------------------------------------------------ running

fn host_target() -> Result<Target, String> {
    Target::host().ok_or_else(|| "pill-link service supports macOS (launchd) and Linux (systemd) only".to_owned())
}

fn run(cmd: &str, args: &[&str]) -> Result<Output, String> {
    Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("running `{cmd}`: {e}"))
}

fn run_checked(cmd: &str, args: &[&str]) -> Result<(), String> {
    let out = run(cmd, args)?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "`{cmd} {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

fn uid() -> Result<String, String> {
    let out = run("id", &["-u"])?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// `launchctl bootstrap`, retried briefly: right after `bootout` launchd may
/// still be tearing the old job down and refuse the new one.
fn launchd_bootstrap(domain: &str, plist: &str) -> Result<(), String> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 1;
    loop {
        match run_checked("launchctl", &["bootstrap", domain, plist]) {
            Ok(()) => return Ok(()),
            Err(e) if attempt >= ATTEMPTS => return Err(e),
            Err(_) => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
}

/// Command that restarts the installed service.
pub fn restart_hint(target: Target) -> String {
    match target {
        Target::Macos => format!("launchctl kickstart -k gui/$(id -u)/{LAUNCHD_LABEL}"),
        Target::Linux => format!("systemctl --user restart {SYSTEMD_UNIT}"),
    }
}

/// Creates `dir` (and its parents) readable by its owner only.
fn private_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))
}

/// Writes `text` to `path` through a temporary file in the same directory,
/// so a crash never leaves half a file; mode 0600 on Unix.
fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        use std::io::Write;
        let mut file = options.open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("writing {}: {e}", path.display()))
}

/// A warning when `env_file` is readable by group or others (it may hold
/// `PILL_LINK_METRICS_TOKEN`).
#[cfg(unix)]
pub fn env_file_permission_warning(env_file: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(env_file).ok()?.permissions().mode();
    (mode & 0o077 != 0).then(|| {
        format!(
            "warning: {} is readable by other users (mode {:o}); run `chmod 600` on it",
            env_file.display(),
            mode & 0o777
        )
    })
}

#[cfg(not(unix))]
pub fn env_file_permission_warning(_: &Path) -> Option<String> {
    None
}

/// Creates or updates the env file with the options' settings and checks
/// that the relay would start with it. Returns the settings it holds.
pub fn prepare_env_file(path: &Path, opts: &Options) -> Result<Config, String> {
    let updates = opts.updates();
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("reading {}: {e}", path.display())),
    };
    let text = match &existing {
        Some(text) => update_env(text, &updates).map_err(|e| format!("{}: {e}", path.display()))?,
        None => {
            // A new file always names where to listen and where pairing
            // links go, so they are there to edit.
            let mut all: Vec<(&str, &str)> = vec![
                ("PILL_LINK_LISTEN", opts.listen.as_deref().unwrap_or(DEFAULT_LISTEN)),
                ("PILL_LINK_APP_URL", opts.app_url.as_deref().unwrap_or(DEFAULT_APP_URL)),
            ];
            if let Some(url) = &opts.public_url {
                all.insert(1, ("PILL_LINK_PUBLIC_URL", url));
            }
            new_env_file(&all)?
        }
    };
    let config = parse_env(&text)
        .and_then(|vars| check_env(&vars))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if existing.as_deref() != Some(text.as_str()) {
        if let Some(dir) = path.parent() {
            private_dir(dir)?;
        }
        write_private(path, &text)?;
        println!(
            "{} {}",
            if existing.is_some() { "updated" } else { "wrote" },
            path.display()
        );
    }
    Ok(config)
}

/// `pill-link service print`.
fn print(opts: &Options) -> Result<(), String> {
    let target = match opts.target {
        Some(t) => t,
        None => host_target()?,
    };
    let home = home_dir()?;
    let spec = build_spec(target, opts, &home, default_env_file(&home))?;
    print!("{}", render(target, &spec));
    Ok(())
}

/// `pill-link service install`.
fn install(opts: &Options) -> Result<(), String> {
    let target = host_target()?;
    let home = home_dir()?;
    let spec = build_spec(target, opts, &home, default_env_file(&home))?;
    let config = prepare_env_file(&spec.env_file, opts)?;
    if let Some(warning) = env_file_permission_warning(&spec.env_file) {
        eprintln!("{warning}");
    }
    let path = target.unit_path(&home);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    if let Some(dir) = spec.log_path.as_deref().and_then(Path::parent) {
        private_dir(dir)?;
    }
    std::fs::write(&path, render(target, &spec)).map_err(|e| format!("writing {}: {e}", path.display()))?;
    println!("wrote {}", path.display());
    if opts.no_load {
        println!("not loaded (--no-load)");
        return Ok(());
    }
    let p = display(&path);
    match target {
        Target::Macos => {
            let domain = format!("gui/{}", uid()?);
            // Replace a previously loaded copy; a missing one is fine.
            let _ = run("launchctl", &["bootout", &domain, &p]);
            launchd_bootstrap(&domain, &p)?;
        }
        Target::Linux => {
            run_checked("systemctl", &["--user", "daemon-reload"])?;
            run_checked("systemctl", &["--user", "enable", SYSTEMD_UNIT])?;
            // restart, not start: a running relay picks up the new settings.
            run_checked("systemctl", &["--user", "restart", SYSTEMD_UNIT])?;
        }
    }
    let origin = config
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{}", config.listen));
    println!("loaded: pill-link listens on {}, hubs dial {origin}", config.listen);
    println!("restart with: {}", restart_hint(target));
    match &spec.log_path {
        Some(log) => println!("logs: {}", log.display()),
        None => println!("logs: journalctl --user -u {SYSTEMD_UNIT} -f"),
    }
    if target == Target::Linux {
        println!("to keep it running after you log out (servers): sudo loginctl enable-linger \"$(id -un)\"");
    }
    Ok(())
}

/// `pill-link service uninstall`.
fn uninstall() -> Result<(), String> {
    let target = host_target()?;
    let path = target.unit_path(&home_dir()?);
    let p = display(&path);
    match target {
        Target::Macos => {
            let _ = run("launchctl", &["bootout", &format!("gui/{}", uid()?), &p]);
        }
        Target::Linux => {
            let _ = run("systemctl", &["--user", "disable", "--now", SYSTEMD_UNIT]);
        }
    }
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("removing {}: {e}", path.display()))?;
        println!("removed {}", path.display());
    } else {
        println!("not installed ({} does not exist)", path.display());
    }
    if target == Target::Linux {
        let _ = run("systemctl", &["--user", "daemon-reload"]);
    }
    println!("the env file is kept; delete it yourself if you no longer need it");
    Ok(())
}

/// `pill-link service status`. Exits 0 when the relay answers `/healthz`.
fn status(opts: &Options) -> Result<bool, String> {
    let target = host_target()?;
    let home = home_dir()?;
    let path = target.unit_path(&home);
    println!(
        "unit file: {} ({})",
        path.display(),
        if path.exists() { "present" } else { "missing" }
    );
    match target {
        Target::Macos => {
            let out = run("launchctl", &["print", &format!("gui/{}/{LAUNCHD_LABEL}", uid()?)])?;
            let text = String::from_utf8_lossy(&out.stdout);
            let state = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("state = "))
                .unwrap_or("unknown");
            if out.status.success() {
                println!("launchd: loaded (state {state})");
            } else {
                println!("launchd: not loaded");
            }
        }
        Target::Linux => {
            let out = run("systemctl", &["--user", "is-active", SYSTEMD_UNIT])?;
            let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            println!("systemd: {}", if state.is_empty() { "unknown" } else { &state });
        }
    }
    let env_file = match &opts.env_file {
        Some(e) => absolute(e)?,
        None => default_env_file(&home),
    };
    let vars = match std::fs::read_to_string(&env_file) {
        Ok(text) => match parse_env(&text) {
            Ok(vars) => {
                println!("env file: {}", env_file.display());
                vars
            }
            Err(e) => {
                println!("env file: {} (invalid, {e})", env_file.display());
                BTreeMap::new()
            }
        },
        Err(_) => {
            println!("env file: {} (missing)", env_file.display());
            BTreeMap::new()
        }
    };
    let listen = check_env(&vars).map(|c| c.listen).unwrap_or(DEFAULT_PROBE);
    let addr = crate::probe_addr(listen);
    let healthy = crate::probe_healthz(addr);
    println!(
        "health: {} (http://{addr}/healthz)",
        if healthy { "ok" } else { "not answering" }
    );
    Ok(healthy)
}

/// `pill-link service …`.
pub fn main(args: &[String]) -> ExitCode {
    let action = match parse_args(args) {
        Ok(action) => action,
        Err(e) => {
            eprintln!("pill-link: {e}");
            return ExitCode::from(2);
        }
    };
    let result = match action {
        Action::Help => {
            print!("{HELP}");
            Ok(true)
        }
        Action::Print(opts) => print(&opts).map(|()| true),
        Action::Install(opts) => install(&opts).map(|()| true),
        Action::Uninstall => uninstall().map(|()| true),
        Action::Status(opts) => status(&opts),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("pill-link: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> UnitSpec {
        UnitSpec {
            binary: PathBuf::from("/opt/pill link/bin/pill-link"),
            env_file: PathBuf::from("/home/u/.config/pill-link/pill-link & co.env"),
            working_dir: PathBuf::from("/home/u/.config/pill-link"),
            log_path: Some(PathBuf::from("/home/u/Library/Logs/pill-link/pill-link.log")),
        }
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    /// A fresh empty directory under the system temp dir.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pill-link-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn launchd_plist_escapes_sources_the_env_file_and_keeps_alive() {
        let x = render_launchd(&spec());
        assert!(x.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(x.contains("<key>Label</key>\n  <string>com.pill.pill-link</string>"));
        assert!(x.contains("<string>/bin/sh</string>\n    <string>-c</string>"));
        assert!(
            x.contains(
                "<string>set -a; . &apos;/home/u/.config/pill-link/pill-link &amp; co.env&apos;; set +a; \
                 exec &apos;/opt/pill link/bin/pill-link&apos;</string>"
            ),
            "{x}"
        );
        assert!(!x.contains("link & co"), "a bare & would break the XML");
        assert!(x.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(x.contains("<key>KeepAlive</key>\n  <true/>"));
        assert!(x.contains("<key>ThrottleInterval</key>\n  <integer>10</integer>"));
        assert!(x.contains("<key>WorkingDirectory</key>\n  <string>/home/u/.config/pill-link</string>"));
        assert_eq!(
            x.matches("<string>/home/u/Library/Logs/pill-link/pill-link.log</string>")
                .count(),
            2
        );
        // Well formed: every opened element is closed.
        for tag in ["dict", "array", "plist"] {
            assert_eq!(
                x.matches(&format!("<{tag}")).count(),
                x.matches(&format!("</{tag}>")).count(),
                "{tag}"
            );
        }
        let mut s = spec();
        s.log_path = None;
        assert!(!render_launchd(&s).contains("StandardOutPath"));
    }

    #[test]
    fn launchd_wrapper_survives_single_quotes_in_paths() {
        let mut s = spec();
        s.env_file = PathBuf::from("/srv/it's.env");
        s.binary = PathBuf::from("/opt/o'brien/pill-link");
        let x = render_launchd(&s);
        assert!(
            x.contains(
                "set -a; . &apos;/srv/it&apos;\\&apos;&apos;s.env&apos;; set +a; exec &apos;/opt/o&apos;\\&apos;&apos;brien/pill-link&apos;"
            ),
            "{x}"
        );
    }

    #[test]
    fn systemd_unit_restarts_on_failure_and_reads_the_env_file() {
        let mut s = spec();
        s.log_path = None;
        let u = render_systemd(&s);
        assert!(u.contains("ExecStart=\"/opt/pill link/bin/pill-link\"\n"), "{u}");
        assert!(
            u.contains("EnvironmentFile=/home/u/.config/pill-link/pill-link & co.env\n"),
            "{u}"
        );
        assert!(u.contains("WorkingDirectory=/home/u/.config/pill-link\n"));
        assert!(u.contains("Restart=on-failure\nRestartSec=5\n"));
        assert!(u.contains("KillSignal=SIGTERM\nTimeoutStopSec=15\n"));
        assert!(u.contains("NoNewPrivileges=true\n"));
        assert!(u.contains("After=network-online.target\nWants=network-online.target\n"));
        assert!(u.contains("[Install]\nWantedBy=default.target\n"));
        assert!(!u.contains("StandardOutput"), "the journal by default");

        s.log_path = Some(PathBuf::from("/var/log/pill link/relay.log"));
        let u = render_systemd(&s);
        assert!(u.contains("StandardOutput=append:/var/log/pill link/relay.log\n"));
        assert!(u.contains("StandardError=append:/var/log/pill link/relay.log\n"));
    }

    #[test]
    fn systemd_specifiers_and_variables_are_escaped() {
        assert_eq!(systemd_quote("/a/b"), "/a/b");
        assert_eq!(systemd_quote("/a b"), "\"/a b\"");
        assert_eq!(systemd_quote("50%"), "50%%");
        assert_eq!(systemd_quote("$HOME"), "$$HOME");
        assert_eq!(systemd_quote("a\"b"), "a\\\"b");
        assert_eq!(systemd_quote("a;b"), "\"a;b\"");
        assert_eq!(systemd_quote(""), "\"\"");
        assert_eq!(systemd_path("/a b/50%/$x"), "/a b/50%%/$x");

        let s = UnitSpec {
            binary: PathBuf::from("/opt/pl $x/bin/pill-link"),
            env_file: PathBuf::from("/srv/my pl/100%/r $1.env"),
            working_dir: PathBuf::from("/srv/my pl/100%"),
            log_path: Some(PathBuf::from("/srv/my pl/100%/$logs/r.log")),
        };
        s.validate().unwrap();
        let u = render_systemd(&s);
        assert!(u.contains("ExecStart=\"/opt/pl $$x/bin/pill-link\"\n"), "{u}");
        assert!(u.contains("EnvironmentFile=/srv/my pl/100%%/r $1.env\n"), "{u}");
        assert!(u.contains("WorkingDirectory=/srv/my pl/100%%\n"), "{u}");
        assert!(
            u.contains("StandardOutput=append:/srv/my pl/100%%/$logs/r.log\n"),
            "{u}"
        );
    }

    #[test]
    fn line_breaks_and_relative_paths_in_unit_values_are_rejected() {
        let base = spec();
        base.validate().unwrap();
        let cases = [
            UnitSpec {
                binary: PathBuf::from("/bin/x\nExecStartPre=/bin/evil"),
                ..base.clone()
            },
            UnitSpec {
                env_file: PathBuf::from("/e\r.env"),
                ..base.clone()
            },
            UnitSpec {
                working_dir: PathBuf::from("/srv/a\nb"),
                ..base.clone()
            },
            UnitSpec {
                log_path: Some(PathBuf::from("/l\n.log")),
                ..base.clone()
            },
        ];
        for c in cases {
            let err = c.validate().unwrap_err();
            assert!(err.contains("line break"), "{err}");
        }
        let err = UnitSpec {
            binary: PathBuf::from("bin/pill-link"),
            ..base
        }
        .validate()
        .unwrap_err();
        assert!(err.contains("absolute"), "{err}");
    }

    #[test]
    fn unit_paths_and_hints_per_target() {
        let home = Path::new("/home/u");
        assert_eq!(
            Target::Macos.unit_path(home),
            PathBuf::from("/home/u/Library/LaunchAgents/com.pill.pill-link.plist")
        );
        assert_eq!(
            Target::Linux.unit_path(home),
            PathBuf::from("/home/u/.config/systemd/user/pill-link.service")
        );
        assert!(restart_hint(Target::Macos).contains("kickstart -k gui/$(id -u)/com.pill.pill-link"));
        assert_eq!(
            restart_hint(Target::Linux),
            "systemctl --user restart pill-link.service"
        );
        assert_eq!(
            default_log(Target::Macos, home),
            Some(PathBuf::from("/home/u/Library/Logs/pill-link/pill-link.log"))
        );
        assert_eq!(default_log(Target::Linux, home), None);
    }

    #[test]
    fn config_dir_follows_xdg_when_absolute() {
        let home = Path::new("/home/u");
        assert_eq!(config_dir(home, None), PathBuf::from("/home/u/.config/pill-link"));
        assert_eq!(
            config_dir(home, Some(Path::new("/xdg"))),
            PathBuf::from("/xdg/pill-link")
        );
        // The XDG spec says to ignore a relative value.
        assert_eq!(
            config_dir(home, Some(Path::new("rel"))),
            PathBuf::from("/home/u/.config/pill-link")
        );
    }

    #[test]
    fn env_lines_are_bare_when_safe_and_quoted_otherwise() {
        assert_eq!(
            env_line("PILL_LINK_LISTEN", "127.0.0.1:8080").unwrap(),
            "PILL_LINK_LISTEN=127.0.0.1:8080"
        );
        assert_eq!(
            env_line("PILL_LINK_PUBLIC_URL", "https://relay.example.com").unwrap(),
            "PILL_LINK_PUBLIC_URL=https://relay.example.com"
        );
        assert_eq!(
            env_line("PILL_LINK_LISTEN", "[::1]:8080").unwrap(),
            "PILL_LINK_LISTEN=[::1]:8080"
        );
        assert_eq!(env_line("K", "").unwrap(), "K=\"\"");
        assert_eq!(env_line("K", "a b").unwrap(), "K=\"a b\"");
        assert_eq!(env_line("K", "it's").unwrap(), "K=\"it's\"");
        assert_eq!(env_line("K", r#"a"b\c$d`e"#).unwrap(), r#"K="a\"b\\c\$d\`e""#);
        assert_eq!(env_line("K", "#not-a-comment").unwrap(), "K=\"#not-a-comment\"");
        assert_eq!(env_line("K", "x;rm -rf ~").unwrap(), "K=\"x;rm -rf ~\"");
        for bad in ["a\nb", "a\rb", "a\0b"] {
            assert!(env_line("K", bad).unwrap_err().contains("line break"), "{bad:?}");
        }
        for bad in ["", "1A", "A-B", "A B", "A=B"] {
            assert!(env_line(bad, "v").unwrap_err().contains("variable name"), "{bad:?}");
        }
    }

    #[test]
    fn env_lines_read_back_exactly() {
        for value in [
            "plain",
            "https://relay.example.com",
            "",
            "a b",
            "it's",
            r#"a"b\c$d`e"#,
            "trailing\\",
            "$(id)",
            "50% off #1",
            "ünïcödé",
        ] {
            let line = env_line("K", value).unwrap();
            assert_eq!(
                parse_env(&line).unwrap().get("K").map(String::as_str),
                Some(value),
                "{line}"
            );
        }
    }

    /// The real readers agree with `env_line`: POSIX `sh` (how the launchd
    /// agent loads the file) reads every value back unchanged.
    #[cfg(unix)]
    #[test]
    fn env_lines_read_back_exactly_in_a_real_shell() {
        let dir = temp_dir("sh");
        let values = [
            "https://relay.example.com",
            "a b",
            "it's",
            r#"a"b\c$d`e"#,
            "trailing\\",
            "$(id)",
            "",
        ];
        let mut text = String::new();
        for (i, v) in values.iter().enumerate() {
            text.push_str(&env_line(&format!("V{i}"), v).unwrap());
            text.push('\n');
        }
        let file = dir.join("t.env");
        std::fs::write(&file, &text).unwrap();
        let script = format!(
            "set -a; . {}; set +a; printf '%s\\0' {}",
            sh_quote(&display(&file)),
            (0..values.len())
                .map(|i| format!("\"$V{i}\""))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .env_clear()
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let got: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .split('\0')
            .map(str::to_owned)
            .collect();
        assert_eq!(&got[..values.len()], &values.map(str::to_owned)[..], "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Hand-written lines in the subset both readers agree on.
    const SHARED: &str = "\
# a comment
   # an indented comment

PILL_LINK_LISTEN=0.0.0.0:8080
  PILL_LINK_PUBLIC_URL=https://relay.example.com
PILL_LINK_APP_URL='https://app.pill.link/x?a=1&b=2'
PILL_LINK_METRICS_TOKEN=\"tok \\$en\\\\with \\\"quotes\\\" and 'apostrophes'\"
PILL_LINK_RATE_TUNNEL=120/60
PILL_LINK_CLIENT_IP_HEADER=
PILL_LINK_LOG_FORMAT=\"\"
PILL_LINK_LISTEN=127.0.0.1:9090
";

    #[test]
    fn parse_env_reads_the_subset_systemd_and_a_shell_share() {
        let vars = parse_env(SHARED).unwrap();
        assert_eq!(
            vars.get("PILL_LINK_LISTEN").unwrap(),
            "127.0.0.1:9090",
            "a later line wins"
        );
        assert_eq!(vars.get("PILL_LINK_PUBLIC_URL").unwrap(), "https://relay.example.com");
        assert_eq!(
            vars.get("PILL_LINK_APP_URL").unwrap(),
            "https://app.pill.link/x?a=1&b=2"
        );
        assert_eq!(
            vars.get("PILL_LINK_METRICS_TOKEN").unwrap(),
            r#"tok $en\with "quotes" and 'apostrophes'"#
        );
        assert_eq!(vars.get("PILL_LINK_RATE_TUNNEL").unwrap(), "120/60");
        assert_eq!(vars.get("PILL_LINK_CLIENT_IP_HEADER").unwrap(), "");
        assert_eq!(vars.get("PILL_LINK_LOG_FORMAT").unwrap(), "");
        assert_eq!(vars.len(), 7);
    }

    /// A real POSIX shell reads the shared subset exactly as `parse_env` does.
    #[cfg(unix)]
    #[test]
    fn parse_env_agrees_with_a_real_shell() {
        let dir = temp_dir("shared");
        let file = dir.join("shared.env");
        std::fs::write(&file, SHARED).unwrap();
        let vars = parse_env(SHARED).unwrap();
        let keys: Vec<&String> = vars.keys().collect();
        let script = format!(
            "set -a; . {}; set +a; printf '%s\\0' {}",
            sh_quote(&display(&file)),
            keys.iter().map(|k| format!("\"${k}\"")).collect::<Vec<_>>().join(" ")
        );
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .env_clear()
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let got: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .split('\0')
            .map(str::to_owned)
            .collect();
        let want: Vec<String> = vars.values().cloned().collect();
        assert_eq!(&got[..want.len()], &want[..]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parse_env_refuses_what_systemd_and_a_shell_read_differently() {
        for (text, line, why) in [
            (
                "A=1\nexport PILL_LINK_PUBLIC_URL=https://relay.example.com\n",
                2,
                "export",
            ),
            ("PILL_LINK_LISTEN=127.0.0.1:8080 # behind nginx\n", 1, "space"),
            ("A=1\n\n; a comment\n", 3, "`;`"),
            ("not an assignment\n", 1, "not a KEY=value"),
            ("PILL LINK=1\n", 1, "not a KEY=value"),
            ("K =1\n", 1, "not a KEY=value"),
            ("K=a b\n", 1, "space"),
            ("K=a;b\n", 1, "double quotes"),
            ("K=$HOME\n", 1, "double quotes"),
            ("K=~/x\n", 1, "double quotes"),
            ("K=a\\\n", 1, "double quotes"),
            ("K=it's\n", 1, "double quotes"),
            ("K=\"open\n", 1, "never closed"),
            ("K='open\n", 1, "never closed"),
            ("K=\"a\"b\n", 1, "follows the closing quote"),
            ("K='a' # c\n", 1, "follows the closing quote"),
            ("K=\"$HOME\"\n", 1, "expand"),
            ("K=\"`id`\"\n", 1, "expand"),
            ("K=\"a\\nb\"\n", 1, "backslash"),
        ] {
            let err = parse_env(text).unwrap_err();
            assert!(err.starts_with(&format!("line {line}: ")), "{text:?}: {err}");
            assert!(err.contains(why), "{text:?}: {err}");
        }
        // The value is never quoted back (it may be a token).
        let err = parse_env("PILL_LINK_METRICS_TOKEN=secret value-123\n").unwrap_err();
        assert!(!err.contains("secret") && !err.contains("value-123"), "{err}");
    }

    #[test]
    fn update_env_replaces_in_place_drops_duplicates_and_keeps_the_rest() {
        let before = "\
# header
PILL_LINK_LISTEN=0.0.0.0:8080
# PILL_LINK_PUBLIC_URL=https://commented.example
PILL_LINK_METRICS_TOKEN=keep-me-0123456789
PILL_LINK_LISTEN=0.0.0.0:9999
";
        let after = update_env(
            before,
            &[
                ("PILL_LINK_LISTEN", "127.0.0.1:8080"),
                ("PILL_LINK_PUBLIC_URL", "https://relay.example.com"),
            ],
        )
        .unwrap();
        assert_eq!(
            after,
            "\
# header
PILL_LINK_LISTEN=127.0.0.1:8080
# PILL_LINK_PUBLIC_URL=https://commented.example
PILL_LINK_METRICS_TOKEN=keep-me-0123456789
PILL_LINK_PUBLIC_URL=https://relay.example.com
"
        );
        // Nothing to change: the same text.
        assert_eq!(update_env(&after, &[]).unwrap(), after);
        assert!(update_env("", &[("K", "a\nb")]).is_err());
        // A line the readers disagree on is refused, not rewritten or kept.
        let err = update_env(
            "PILL_LINK_LISTEN=0.0.0.0:8080\nexport PILL_LINK_LISTEN=0.0.0.0:9999\n",
            &[("PILL_LINK_LISTEN", "127.0.0.1:8080")],
        )
        .unwrap_err();
        assert!(err.starts_with("line 2: ") && err.contains("export"), "{err}");
    }

    #[test]
    fn a_new_env_file_starts_the_relay_on_loopback_without_a_public_url() {
        let text = new_env_file(&[
            ("PILL_LINK_LISTEN", DEFAULT_LISTEN),
            ("PILL_LINK_APP_URL", DEFAULT_APP_URL),
        ])
        .unwrap();
        assert!(text.starts_with("# pill-link settings"));
        let config = check_env(&parse_env(&text).unwrap()).unwrap();
        assert_eq!(config.listen.to_string(), "127.0.0.1:8080");
        assert_eq!(config.app_url.as_deref(), Some("https://app.pill.link"));
    }

    #[test]
    fn check_env_refuses_what_the_relay_would_refuse() {
        let vars = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
        };
        // Beyond loopback the relay needs its public origin.
        assert!(check_env(&vars(&[("PILL_LINK_LISTEN", "0.0.0.0:8080")])).is_err());
        let ok = check_env(&vars(&[
            ("PILL_LINK_LISTEN", "0.0.0.0:8080"),
            ("PILL_LINK_PUBLIC_URL", "https://relay.example.com"),
        ]))
        .unwrap();
        assert_eq!(ok.public_url.as_deref(), Some("https://relay.example.com"));
        assert!(
            check_env(&vars(&[
                ("PILL_LINK_LISTEN", "0.0.0.0:8080"),
                ("PILL_LINK_PUBLIC_URL", "https://relay.example.com/a-path"),
            ]))
            .is_err()
        );
        assert!(check_env(&vars(&[("PILL_LINK_LISTEN", "not an address")])).is_err());
    }

    #[test]
    fn prepare_env_file_creates_private_updates_and_refuses_bad_settings() {
        let dir = temp_dir("prepare");
        let env = dir.join("conf/pill-link.env");

        let opts = Options {
            listen: Some("0.0.0.0:8080".into()),
            public_url: Some("https://relay.example.com".into()),
            ..Options::default()
        };
        let config = prepare_env_file(&env, &opts).unwrap();
        assert_eq!(config.public_url.as_deref(), Some("https://relay.example.com"));
        let text = std::fs::read_to_string(&env).unwrap();
        assert!(text.contains(
            "PILL_LINK_LISTEN=0.0.0.0:8080\nPILL_LINK_PUBLIC_URL=https://relay.example.com\n\
             PILL_LINK_APP_URL=https://app.pill.link\n"
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&env).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(env.parent().unwrap()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert!(env_file_permission_warning(&env).is_none());
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(env_file_permission_warning(&env).unwrap().contains("chmod 600"));
            std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        // A hand edit survives a re-install that changes one setting.
        std::fs::write(&env, format!("{text}PILL_LINK_METRICS_TOKEN=a-long-enough-token-123\n")).unwrap();
        let opts = Options {
            app_url: Some("https://app.example.com".into()),
            ..Options::default()
        };
        prepare_env_file(&env, &opts).unwrap();
        let text = std::fs::read_to_string(&env).unwrap();
        assert!(text.contains("PILL_LINK_APP_URL=https://app.example.com\n"));
        assert!(text.contains("PILL_LINK_METRICS_TOKEN=a-long-enough-token-123\n"));
        assert!(text.contains("PILL_LINK_PUBLIC_URL=https://relay.example.com\n"));

        // A setting the relay would refuse is never written.
        let opts = Options {
            public_url: Some("https://relay.example.com/path".into()),
            ..Options::default()
        };
        assert!(prepare_env_file(&env, &opts).is_err());
        assert_eq!(std::fs::read_to_string(&env).unwrap(), text);
        let fresh = dir.join("other/pill-link.env");
        let opts = Options {
            listen: Some("0.0.0.0:8080".into()),
            ..Options::default()
        };
        let err = prepare_env_file(&fresh, &opts).unwrap_err();
        assert!(err.contains("PILL_LINK_PUBLIC_URL"), "{err}");
        assert!(!fresh.exists());
        // A hand edit systemd would read differently is refused, naming the
        // file and the line, and the file is left as it was.
        let edited = format!("{text}export PILL_LINK_METRICS_TOKEN=a-long-enough-token-123\n");
        std::fs::write(&env, &edited).unwrap();
        let opts = Options {
            app_url: Some("https://app.pill.link".into()),
            ..Options::default()
        };
        let err = prepare_env_file(&env, &opts).unwrap_err();
        let line = edited.lines().count();
        assert!(err.contains(&format!("{}: line {line}: ", env.display())), "{err}");
        assert!(err.contains("export"), "{err}");
        assert_eq!(std::fs::read_to_string(&env).unwrap(), edited);
        // No temp files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(env.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_spec_resolves_defaults_per_target() {
        let home = Path::new("/home/u");
        let opts = Options {
            binary: Some(PathBuf::from("/opt/pl/pill-link")),
            ..Options::default()
        };
        let default_env = PathBuf::from("/home/u/.config/pill-link/pill-link.env");
        let mac = build_spec(Target::Macos, &opts, home, default_env.clone()).unwrap();
        assert_eq!(mac.binary, PathBuf::from("/opt/pl/pill-link"));
        assert_eq!(mac.env_file, default_env);
        assert_eq!(mac.working_dir, PathBuf::from("/home/u/.config/pill-link"));
        assert_eq!(
            mac.log_path,
            Some(PathBuf::from("/home/u/Library/Logs/pill-link/pill-link.log"))
        );
        let linux = build_spec(Target::Linux, &opts, home, default_env.clone()).unwrap();
        assert_eq!(linux.log_path, None);

        let opts = Options {
            binary: Some(PathBuf::from("/opt/pl/pill-link")),
            env_file: Some(PathBuf::from("/etc/pill-link/relay.env")),
            log_path: Some(PathBuf::from("/var/log/pill-link.log")),
            ..Options::default()
        };
        let s = build_spec(Target::Linux, &opts, home, default_env).unwrap();
        assert_eq!(s.env_file, PathBuf::from("/etc/pill-link/relay.env"));
        assert_eq!(s.working_dir, PathBuf::from("/etc/pill-link"));
        assert_eq!(s.log_path, Some(PathBuf::from("/var/log/pill-link.log")));
    }

    #[test]
    fn parse_args_reads_every_subcommand_and_flag_form() {
        assert_eq!(parse_args(&[]).unwrap(), Action::Help);
        assert_eq!(parse_args(&strings(&["--help"])).unwrap(), Action::Help);
        assert_eq!(parse_args(&strings(&["install", "-h"])).unwrap(), Action::Help);
        assert_eq!(
            parse_args(&strings(&["status"])).unwrap(),
            Action::Status(Options::default())
        );
        assert_eq!(
            parse_args(&strings(&["status", "--env-file", "/e.env"])).unwrap(),
            Action::Status(Options {
                env_file: Some("/e.env".into()),
                ..Options::default()
            })
        );
        assert_eq!(parse_args(&strings(&["uninstall"])).unwrap(), Action::Uninstall);
        let Action::Install(o) = parse_args(&strings(&[
            "install",
            "--env-file",
            "/etc/pl.env",
            "--listen=0.0.0.0:8080",
            "--public-url",
            "https://relay.example.com",
            "--app-url=https://app.pill.link/x=y",
            "--binary",
            "/opt/pill-link",
            "--log",
            "/var/log/pl.log",
            "--no-load",
        ]))
        .unwrap() else {
            panic!("not install");
        };
        assert_eq!(
            o,
            Options {
                env_file: Some("/etc/pl.env".into()),
                listen: Some("0.0.0.0:8080".into()),
                public_url: Some("https://relay.example.com".into()),
                app_url: Some("https://app.pill.link/x=y".into()),
                binary: Some("/opt/pill-link".into()),
                log_path: Some("/var/log/pl.log".into()),
                no_load: true,
                target: None,
            }
        );
        assert_eq!(
            o.updates(),
            vec![
                ("PILL_LINK_LISTEN", "0.0.0.0:8080"),
                ("PILL_LINK_PUBLIC_URL", "https://relay.example.com"),
                ("PILL_LINK_APP_URL", "https://app.pill.link/x=y"),
            ]
        );
        let Action::Print(o) = parse_args(&strings(&["print", "--target", "linux"])).unwrap() else {
            panic!("not print");
        };
        assert_eq!(o.target, Some(Target::Linux));
        let Action::Print(o) = parse_args(&strings(&["print", "--target=macos"])).unwrap() else {
            panic!("not print");
        };
        assert_eq!(o.target, Some(Target::Macos));
    }

    #[test]
    fn parse_args_refuses_unknown_missing_and_misplaced_flags() {
        for (args, want) in [
            (&["frobnicate"][..], "unknown service command"),
            (&["install", "--bogus"][..], "unknown argument"),
            (&["install", "--listen"][..], "needs a value"),
            (&["install", "--target", "linux"][..], "does not take --target"),
            (&["print", "--no-load"][..], "does not take --no-load"),
            (&["print", "--target", "windows"][..], "expected macos or linux"),
            (&["status", "--listen", "x"][..], "does not take --listen"),
            (&["uninstall", "--env-file", "x"][..], "does not take --env-file"),
            (&["install", "--no-load=yes"][..], "unknown argument"),
        ] {
            let err = parse_args(&strings(args)).unwrap_err();
            assert!(err.contains(want), "{args:?}: {err}");
        }
    }

    #[test]
    fn help_names_every_subcommand_and_option() {
        for word in [
            "install",
            "status",
            "uninstall",
            "print",
            "--env-file",
            "--listen",
            "--public-url",
            "--app-url",
            "--binary",
            "--log",
            "--no-load",
            "--target",
        ] {
            assert!(HELP.contains(word), "{word}");
        }
    }
}
