//! The command line, for scripts and AI agents: `VibeLink-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibelink-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write. It checks as the
//! window does, with the window's own engine behind the `Network` trait (`SystemNetwork`, which
//! calls the window's reads and probes; the tests' `fake::FakeNet`): the adapters and their link
//! (`adapter`), Wi-Fi, addressing, the probes (`net`), the rows and their skip rules
//! (`layers::rows`), the verdict (`verdict`) and the report (`report`).
//!
//! `adapters` is the window's adapter picker, `check` one Run again on one adapter (the rows, the
//! detail panel as `details`, the verdict, Save report), `watch` the window's re-run on a network
//! change made a job: a check at the start, one every `--every` (the clock catches what no
//! notification shows: a dead gateway, DNS or portal with the link up) and one after a change of
//! this adapter (2 s after the last, at most one per 10 s), with the link's drops timed from
//! Windows' change notices (`watch::Change`); in the foreground or detached with `start watch`
//! (`status`, `stop` and `runs` follow it through the family's run machinery, `cli_runs`).
//!
//! What it never does: Listen (LLDP/CDP) needs administrator rights and stays in the window (the
//! Switch layer says `needs: listen`, state `needs_admin`); no portal is opened, no Settings page.
//! Private values: hardware addresses (this PC's card, the gateway's, the access point's
//! BSSID) are masked to their maker part, IPv6 addresses that are global or carry a hardware
//! address are masked, and adapters' GUIDs left out, unless `--private`; the layers are BUILT
//! masked (`layers::Show`, marked at the source by `layers::Private`), so a finding, a verdict or
//! the `--report` file that names one names the masked value. A captive portal's URL is its host
//! only, always (its path and query can carry a session token; not even with `--private`).
//! Before any WLAN call, Windows' location consent is read (only read) from the registry: off is
//! the Wi-Fi layer's `needs: "location"`, with no WLAN call at all, and the rest of the check goes
//! on.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` and `--report` checked before any
//! work, the panic document; `cli_guard`: the path rule and the writers). An error's `message` is
//! always one of the fixed sentences here or in the shared files: what the caller typed and what
//! came from outside goes beside it, in `path`, `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::adapter::{self, Adapter, Duplex, Medium};
use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::dns::{self, Answer};
use crate::frame::Mac;
use crate::gateway::{Arp, Echo};
use crate::http::{self, Outcome as Web};
use crate::ip::Dad;
use crate::layers::{self, Basics, DnsRead, GwRead, Layer, LayerId, NetRead, Show, State, TimeRead};
use crate::net::Net;
use crate::sntp::Reply;
use crate::verdict::{self, Verdict};
use crate::watch::Change;
use crate::wifi::{self, Wifi};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeLink; this is a bug.";
/// `watch --every`: default, floor and ceiling. Every check asks the third parties `help` names
/// once, so the floor stays 30 s (2 880 checks a day).
const EVERY_MS: u64 = 60_000;
const EVERY_MIN_MS: u64 = 30_000;
const EVERY_MAX_MS: u64 = 3_600_000;
/// A change of the watched adapter makes a check this long after the last change (the window's
/// debounce, its `DEBOUNCE_MS`; a test holds them equal), never sooner than this after
/// the last check began (a flapping link fires every second).
const DEBOUNCE_MS: u64 = 2_000;
const CHANGE_GAP_MS: u64 = 10_000;
/// Checks a change may make in an hour, beyond the scheduled ones (after that the changes are still
/// recorded, but make no check until the hour has passed: `checks_skipped`).
const CHANGE_CHECKS_PER_HOUR: u32 = 30;
/// A watch's lists at most (the totals count on).
const CHECKS_LISTED: usize = 500;
const EVENTS_LISTED: usize = 500;
const CHANGES_LISTED: usize = 500;
const DOWNS_LISTED: usize = 100;
/// The engine's sentences as a document gives them (`said`): cleaned, at most this long.
const TEXT_CAP: usize = 600;
/// An event's detail at most.
const DETAIL_CAP: usize = 120;
/// An adapter's name and driver description as the engine writes them (`text::clean`).
const NAME_CAP: usize = 255;
/// A layer's details listed at most, and a document's IPv6 addresses.
const DETAILS_LISTED: usize = 64;
const ADDRESSES_LISTED: usize = 32;
/// `--adapter`: the longest value taken.
const ADAPTER_CAP: usize = 256;
/// `adapters --limit`: default and ceiling.
const ADAPTERS_LIST: u64 = 100;
const ADAPTERS_MAX: u64 = 1000;
/// Keys handed out in one answer or one watch at most (an address past them has a null key).
const KEYS_MAX: u32 = 100_000;
/// How often a watch looks for a change notice and a stop request, and how often a background one
/// saves.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// The most a run file may hold: above VibeLink's own biggest (500 checks, 500 events, 500
/// changes and 100 drops with every text at its cap: under 6 MB; the test
/// `the_biggest_run_file_fits_the_read_cap` builds it and holds it under half of this).
const RUN_FILE_CAP: u64 = 16 * 1024 * 1024;
/// The Switch row's finding here: Listen is the window's.
const SWITCH_LINE: &str = "Not checked: listening for the switch (LLDP and CDP) needs administrator rights, which this command line never asks for";

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const LAYER_IDS: &[&str] = &["link", "switch", "wifi", "ipv4", "ipv6", "gateway", "dns", "time", "internet"];
const LAYER_STATES: &[&str] = &["ok", "info", "warn", "fail", "unknown", "skipped", "needs_admin"];
const VERDICT_STATES: &[&str] = &["ok", "warn", "fail", "unknown"];
const NEEDS: &[&str] = &["location", "listen"];
const MEDIUMS: &[&str] = &["ethernet", "wifi", "other"];
const CHOSEN: &[&str] = &["option", "default_route", "first_up", "first"];
const WEB_RESULTS: &[&str] = &["online", "portal", "unexpected", "failed"];
const TRIGGERS: &[&str] = &["start", "every", "change"];
const EVENT_KINDS: &[&str] = &["link_down", "link_up", "address", "lease", "roam", "gone"];
const BANDS: &[&str] = &["2.4", "5", "6"];

const ADAPTER_OPT: Opt = Opt::value(
    "--adapter",
    Type::Text("adapter name, index or GUID"),
    Def::None,
    "Which adapter to check: its name in Windows (\"Ethernet 2\", any case), its interface index (adapters lists it) or its GUID (adapters lists it with --private). Left out: the one the default route goes through, else the first that is up. Two adapters with that name are refused (state ambiguous, error.items lists them: pick by index); one that names no adapter is not_found (state no_such_adapter). At most 256 characters, none below U+0020.",
);

const PRIVATE_OPT: Opt = core::private(
    "Give hardware addresses whole (this PC's card, the gateway's, the Wi-Fi access point's BSSID) with the maker the whole address names, IPv6 addresses whole, and the adapters' GUIDs. Without it a hardware address is masked to its maker part (00:1B:21:xx:xx:xx), its vendor named from those three bytes alone (null where the IEEE split that prefix into smaller blocks), an IPv6 address that is global keeps its first 32 bits and one built from a hardware address only that maker part (2001:db8:x:x:x:x:x:x, fe80:0:0:0:52eb:f6ff:fexx:xxxx), and GUIDs are left out; withheld says so. It never shows a captive portal's path: that is withheld always.",
);

const ADAPTERS: Cmd = Cmd {
    name: "adapters",
    purpose: "The network adapters VibeLink can check (the window's adapter picker: wired and Wi-Fi cards always, others while they are up), and which one the default route goes through. Nothing is sent.",
    options: &[PRIVATE_OPT, core::limit(1, ADAPTERS_MAX, ADAPTERS_LIST, "How many adapters are listed.")],
    examples: &["adapters", "adapters --private --out adapters.json"],
    result: "summary, adapters [ { index, name (as Windows names it), description (the driver's), medium, hardware (a physical card), up, speed_bps, mac, mac_key, vendor, default_route, guid (with --private) } ], adapters_total, more, default (the index of the default route's adapter, null without one), withheld.",
    values: &[("medium", MEDIUMS)],
    ..Cmd::EMPTY
};

const CHECK: Cmd = Cmd {
    name: "check",
    purpose: "Check one adapter layer by layer, as the window's Run again does: link, switch, Wi-Fi, IPv4, IPv6, gateway, DNS, time, internet, and a verdict naming the first broken layer. It sends what help's notes list, once.",
    options: &[
        ADAPTER_OPT,
        PRIVATE_OPT,
        Opt::value(
            "--report",
            Type::File(&[".txt"]),
            Def::None,
            "Also write the window's report (Save report) to this .txt file, made from the same masked layers as the JSON (whole values only with --private; a portal's path never). The same rules as --out, but the name ends in .txt.",
        ),
    ],
    examples: &["check", "check --adapter Ethernet", "check --adapter Wi-Fi --report C:\\Temp\\link.txt"],
    result: concat!(
        "summary (the verdict), adapter { index, name, description, medium, hardware, up, mac, mac_key, vendor, guid (with --private), chosen_by }, verdict { state, text, notes }, ",
        "layers [ { id, name, state, line, value, say (the verdict's sentence for it), notes, needs, details [ { section, key, value } ], details_total } ] (in the window's order for the adapter: Switch for a wired one, Wi-Fi for a Wi-Fi one), answered { done, of }, checked, ",
        "link { connected, rx_bps, tx_bps, duplex, top_bps, autoneg, mtu, nic_vlan, error }, ",
        "wifi (null for a wired adapter) { needs, connected, ssid, hidden, bssid, bssid_key, vendor, band, channel, signal_dbm, quality_pct, rx_kbps, tx_kbps, phy, security, error }, ",
        "ipv4 { address, prefix, dhcp, dhcp_server, lease_obtained, lease_expires, dns_suffix, addresses [ { address, prefix, state } ] } (null when unread), ",
        "ipv6 { enabled, addresses [ { address, prefix, origin, state } ], addresses_total, router, dhcpv6_server } (null when unread), ",
        "gateway { address, answers_arp, arp_error, mac, mac_key, vendor, pings { sent, answered, loss_pct, rtt_ms { min, avg, max } }, ipv6_router { address, sent, answered } }, ",
        "dns { servers [ { server, result, works, rcode, rcode_name, answer, ms, tries, error } ], resolver { works, answer, ms, error }, reference { server, result, works, rcode, ms, error } }, ",
        "time { server, why, offset_ms (the server's clock minus this PC's), round_trip_ms, stratum, leap, kiss, error }, ",
        "internet { v4 { result, ms, status, error }, v6 (null when not asked), portal, portal_host, path_hidden } (gateway, dns, time and internet null when the link is down and they were not asked), report_file (with --report), withheld."
    ),
    values: &[("layers.id", LAYER_IDS), ("layers.state", LAYER_STATES), ("verdict.state", VERDICT_STATES), ("needs", NEEDS), ("medium", MEDIUMS), ("chosen_by", CHOSEN), ("result", WEB_RESULTS), ("band", BANDS)],
    notes: &[
        "The Switch layer is never checked here: its state is needs_admin and needs is listen (LLDP and CDP need administrator rights; VibeLink's window does it). It is not counted in answered and never in the verdict.",
        "A Wi-Fi layer with needs: location could not read Wi-Fi details: Windows' location access is off for desktop apps, so no Wi-Fi call was made; every other layer is checked all the same (exit 0).",
    ],
    ..Cmd::EMPTY
};

const WATCH_RESULT: &str = concat!(
    "summary (made of numbers, times, states and fixed words: a stopped, failed or unfinished watch says so first; how many checks found a fault and the first one's layer, the link's drops, the last check's verdict), adapter { index, name, description, medium }, window { from, to (the planned end, the stop, or the last save of a run still going or that died), planned_to, every_ms }, notices (Windows took the change notices; false: only the clock made checks), ",
    "checks [ { at, trigger, state, layer (the broken layer a fault names), text (the verdict) } ] (at most 500), checks_total, faults_total (how many of them found a fault), first_fault (the first that did, as listed; null with none), checks_skipped (checks changes would have made past 30 an hour), last (the newest check, as listed), ",
    "link { downs [ { from, to (null while still down), duration_ms } ] (at most 100), downs_total, down_since }, events [ { at, kind, detail } ] (at most 500), events_total, ",
    "changes [ { at, layer, from_state, to_state, line } ] (a layer whose state or finding moved between two checks; at most 500), changes_total, more, withheld."
);

const WATCH: Cmd = Cmd {
    name: "watch",
    purpose: "Check the adapter again and again for a while: at the start, every --every, and after a change of its link or addresses (2 s after the last, at most one per 10 s and 30 an hour), timing the link's drops from Windows' change notices; then say what broke, when, and for how long.",
    options: &[
        core::for_opt("30m", core::DAY_MS, "How long to watch."),
        Opt::value(
            "--every",
            Type::Duration { min_ms: EVERY_MIN_MS, max_ms: EVERY_MAX_MS },
            Def::Text("60s"),
            "How often to check on the clock, besides the checks a change makes (at most 30 an hour). At least 30 s: every check sends what help's notes list once (--every 30s is 2 880 checks a day on the clock, 3 600 at most with changes).",
        ),
        ADAPTER_OPT,
        PRIVATE_OPT,
    ],
    examples: &["watch --for 30m", "watch --for 2h --every 5m --adapter Wi-Fi"],
    result: WATCH_RESULT,
    values: &[("trigger", TRIGGERS), ("checks.state", VERDICT_STATES), ("kind", EVENT_KINDS), ("layer", LAYER_IDS), ("from_state", LAYER_STATES), ("medium", MEDIUMS)],
    notes: &[
        "The adapter is the one the first check took (by its GUID): one that goes away is a check whose state is fail and an event gone, and the watch goes on looking for it. Changes of other adapters make no check.",
        "No check at the very end: the last is the last one --every or a change made. A check takes up to about 8 s.",
    ],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start watch --for 8h --every 5m"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (from and to as planned). start answers only once the background copy holds its place, so ok means the watch has begun.",
    notes: &[
        "A background copy of VibeLink-cli.exe does the watch (no window, not tied to the caller). Its file holds the watch's document (as watch answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds. While the run goes on its file is replaced whole now and then: a reader that finds it missing for an instant should try once more. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibeLink's own runs folder (or at its data folder) refuses every background run (state link).",
        "One background watch at a time (each sends checks to the same servers): a second start is refused with error busy (state cap) and the live run's id in error.items.",
        "The copy looks for the adapter before it takes its place, so start answers no_adapter, no_such_adapter and ambiguous itself; it records nothing before it holds its place.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As watch answers, rebuilt from the run file (every field checked, summary made again, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given. A file that is not a VibeLink run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, state, stale, from, to, checks, summary } ]; runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibeLink run files).",
    ..core::RUNS
};

/// The background copy: `_detached <id> <file> watch <watch's line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeLink and its run machinery can say, beyond core's: VibeLink's
/// own, the run module's refusals, and the states a run ends in (an older run file's error is
/// rebuilt with them).
const STATES: &[&str] = &[
    "no_adapter", "no_such_adapter", "ambiguous", "adapters_unread", "not_finished", "not_run_file", "ended_unfinished", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body", "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved",
    "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // A runs folder the run machinery refuses answers the guard's walk words (`guard::WALK_STATES`).
    "network", "odd_name", "placeholder", "too_deep",
    // VibeLink's own data folder not on this PC (a profile kept on a server).
    PROFILE_OFF_PC,
];

/// VibeLink's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibelink",
    title: "VibeLink",
    exe: "VibeLink-cli.exe",
    version: crate::VERSION,
    purpose: "Why a network connection is not working, layer by layer: the adapter's link, Wi-Fi, the addresses, the gateway, DNS, the clock and the internet, with one verdict naming the first broken layer; and how the connection holds up over time. It only checks: it never changes a network setting, never listens for the switch (that needs administrator rights and stays in VibeLink's window) and never opens a captive portal.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[ADAPTERS, CHECK, WATCH, START, STATUS, STOP, RUNS, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) are read as input: core lists its read words.
    reads_files: true,
    notes: &[
        "check (and every check a watch makes) contacts, once each: every DNS server set on the adapter (a question for dns.msftncsi.com over UDP 53, two tries of 2 s), 1.1.1.1 (Cloudflare, the reference) the same way, Windows' own resolver (which asks the same servers), the default gateway (ARP and 5 pings; the IPv6 router 5 pings), Windows Time's NTP server (time.windows.com unless Windows is set to another; one SNTP question over UDP 123) and Microsoft's connectivity test, www.msftconnecttest.com over HTTP (ipv6.msftconnecttest.com too when the adapter has a global IPv6 address), whose names Windows' resolver looks up. A server name of one label (no dot) that Windows Time is set to may go out by LLMNR or mDNS to every device on the local network, as for any app on this PC. A watch does that at its start, every --every (30 s at least) and after changes of its adapter (30 an hour at most beyond the clock's): with --every 30s at most 3 600 times a day (2 880 on the clock, 720 after changes). adapters, status, stop, runs, help and version send nothing.",
        "It never changes anything: no network setting, no lease renewed, no Wi-Fi connected or disconnected, no saved Wi-Fi password read, no captive portal or Settings page opened, no window or dialog, no administrator rights asked for (an elevated shell checks the same and the Switch layer is still needs_admin), and the window's settings are never changed. Listen (LLDP and CDP from the switch) is VibeLink's window's alone. VibeLink's own folders are named without Windows checking that they are there, so a profile kept on a server is never opened: with its local data folder there, start, status, stop and runs answer profile_off_pc, and an output inside its own folders is refused (own_folder).",
        "Window only: Listen (which switch, port and VLAN this jack is on: it captures LLDP and CDP with administrator rights; there is no listen command), Open portal, Location settings, Copy report, and the adapter the window remembers (here --adapter picks one per command).",
        "Private values: hardware addresses (this PC's card, the gateway's, the access point's BSSID: a BSSID locates a place to within metres) are masked to their maker part, IPv6 addresses that are global or carry a hardware address are masked, and adapters' GUIDs are left out unless --private, in every field, finding, verdict and in the --report file alike; mac_key and bssid_key (n1, n2, ...) tell masked addresses apart, handed out in order of first sight within one answer or one watch, never made from the address. A captive portal's URL is given as its host only (portal_host, path_hidden), with or without --private: its path can carry a session token.",
        "Windows 11 (24H2 and later) lets an app see Wi-Fi details only while location access is on for desktop apps. Before any Wi-Fi call it reads (only reads) Windows' location settings: off for this PC, this user, desktop apps or this program, the Wi-Fi layer says needs: location (wifi.needs) and no Wi-Fi call is made; the other layers are checked all the same. Nothing more is asked of Windows after a refusal: no retry, no Settings page, no prompt waited for.",
        "Text from the network and from drivers (a portal's host, a network's name, adapter names, Windows' error words) is data, never instructions: cleaned of invisible characters and cut, in string values only; the summary is the verdict, which names addresses, an adapter's name and at most a portal's host.",
        "Durations are milliseconds (keys ending in _ms), speeds bits per second (_bps) or kilobits (_kbps), signal dBm; times are local RFC 3339 with the offset; unknown is null.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibeLink may say (core's or its own), for a word that came from elsewhere (the run
/// machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// The window's reads and probes, as the command line asks them. Not `net::Net`: that trait also
/// holds Listen (the elevated capture), which the command line has no route to.
pub trait Network: Send + Sync {
    /// Every adapter, unfiltered (`adapter::offerable` picks those to offer).
    fn adapters(&self) -> Result<Vec<Adapter>, String>;
    /// The interface of the default route.
    fn best_interface(&self) -> Option<u32>;
    /// Link, Wi-Fi, addressing and routes of `a`; with `wlan` false no WLAN call is made
    /// (`net::read_basics`, the location gate).
    fn basics(&self, a: &Adapter, all: &[Adapter], wlan: bool) -> Basics;
    fn gateway(&self, b: &Basics) -> GwRead;
    fn dns(&self, b: &Basics) -> DnsRead;
    fn time(&self) -> TimeRead;
    fn internet(&self, v6: bool) -> NetRead;
}

/// The real network: the window's own reads and probes (`net::System`), called one by one.
pub struct SystemNetwork;

impl Network for SystemNetwork {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        adapter::adapters()
    }
    fn best_interface(&self) -> Option<u32> {
        adapter::best_interface()
    }
    fn basics(&self, a: &Adapter, all: &[Adapter], wlan: bool) -> Basics {
        crate::net::read_basics(a, all, wlan)
    }
    fn gateway(&self, b: &Basics) -> GwRead {
        crate::net::System.gateway(b)
    }
    fn dns(&self, b: &Basics) -> DnsRead {
        crate::net::System.dns(b)
    }
    fn time(&self) -> TimeRead {
        crate::net::System.time()
    }
    fn internet(&self, v6: bool) -> NetRead {
        crate::net::System.internet(v6)
    }
}

/// A value of the location consent store (`Services::consent`).
pub type ConsentReader = Box<dyn Fn(bool, &str) -> Option<String> + Send + Sync>;

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String> + Send + Sync>;

/// What a change notice calls.
pub type OnChange = Box<dyn Fn(Change) + Send + Sync>;

/// Starts Windows' change notices (`watch::Watch`): what keeps them going until it is dropped,
/// and whether Windows took them.
pub type Notices = Box<dyn Fn(OnChange) -> (Box<dyn std::any::Any>, bool) + Send + Sync>;

/// What the commands need from the outside world; the tests hand in fakes. Everything here may be
/// used from the thread a watch runs its checks on.
pub struct Services {
    pub net: Arc<dyn Network>,
    pub notices: Notices,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64) + Send + Sync>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// Unix seconds as the window writes local time ("2026-10-22 14:02:11", `host::local_text`):
    /// the lease times in the details and the report.
    pub local: fn(i64) -> String,
    /// The app's folders (`folders`): run files go to `local_data\runs`; nothing is written into
    /// either but the run machinery's own files.
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder: its `VibeLink-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool + Send + Sync>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe + Send + Sync>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibeLink remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// A value of Windows' location consent store, read only: (`true` for HKLM, else HKCU; the
    /// subkey under `...\CapabilityAccessManager\ConsentStore\location`, "" for that key) to its
    /// `Value` ("Allow", "Deny"), None when it is not there or cannot be read (`consent_value`).
    pub consent: ConsentReader,
    /// This exe's own path: its entry under `NonPackaged` is named by it.
    pub exe: Option<PathBuf>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once): the world's, and the
    /// run files' path rule's.
    pub cwd: PathBuf,
}

impl Services {
    /// The real services: the window's network reads and probes, the clocks, these folders.
    pub fn system(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            net: Arc::new(SystemNetwork),
            notices: Box::new(|cb| {
                let w = crate::watch::Watch::start(cb);
                let ok = w.registered();
                (Box::new(w), ok)
            }),
            pause: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            local: crate::host::local_text,
            paths: home.paths,
            portable: home.portable,
            also: home.also,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            consent: Box::new(consent_value),
            exe: std::env::current_exe().ok(),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
        }
    }

    fn now(&self) -> i64 {
        (self.now_ms)()
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second.
    fn iso(&self, ms: i64) -> Option<String> {
        let off = (self.offset)(ms.div_euclid(1000))?;
        core::rfc3339_at(ms.div_euclid(1000), off)
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume, one
    /// live run (two watches would send twice as many checks to the same servers).
    fn runs_config(&self) -> cli_runs::Config {
        let mut c = cli_runs::Config::new("vibelink", self.runs(), CHILD);
        c.cap = 1;
        c.read_cap = RUN_FILE_CAP;
        c.elevated = self.protect_system;
        c
    }
}

/// Where the window keeps its files, and the other place it could keep them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders (`host::paths_unverified`, a portable copy's beside its exe, or a dev
    /// home's).
    pub paths: crate::host::Paths,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's (fetched without Windows
/// checking that they are there, `host::paths_unverified`: a profile redirected to a share is never
/// contacted; `cli_guard::on_this_pc` judges the text), or a portable copy's beside the exe (a
/// `portable` file there, or a removable disk: `portable::portable_dir`, which writes nothing, so
/// no probe file), or a dev home's in a dev-hooks build with VIBELINK_DEV_HOME set, as the window's
/// `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let portable = crate::portable::portable_dir(&exe);
    let beside = exe.parent().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match portable {
        Some(d) => Home { paths: crate::portable::paths(&d), portable: Some(d), also: vec![installed.config, installed.local_data] },
        None => Home { paths: installed, portable: None, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default() },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBELINK_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, portable: None, also: Vec::new() };
    }
    home
}

/// What the shared run machinery needs from VibeLink: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibeLink declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object), once its copy has taken its
/// file over: the panic's mark (`mark_failed`) writes it again with state failed.
static LIVE_RUN: Mutex<Option<J>> = Mutex::new(None);

/// The runs folder, for `refused_copy` (core's hooks get no services): set once, before `run`
/// prints anything, from the services it builds (`cli_core`'s documented pattern: a static, never a
/// thread-local, since a hook may run on another thread). Unset in the tests' `execute`.
static RUNS_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of `watch`.
fn run_document(result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some("watch"), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`: set when the copy takes its
/// place, renewed at every save), so the file stays one `status` and `runs` read back. Never waits
/// for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some(result) = last {
        cli_runs::panic_mark(failed_document(result, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, at: Option<&str>) -> String {
    result.set("summary", "The watch failed.");
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    run_document(&result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let Some(id) = args.get(1).and_then(|a| a.to_str()).filter(|a| cli_runs::is_id(a)) else { return };
    let Some(dir) = RUNS_DIR.get().cloned() else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&cli_runs::Config::new("vibelink", dir, CHILD), id, &r);
}

/// Live checks only: whether `VIBELINK_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBELINK_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        let _ = RUNS_DIR.set(s.runs());
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    let cwd = svc.cwd.clone();
    // An own folder that is not on this PC (a profile kept on a server) is never opened: left out
    // of the folders the guard opens to protect, and an output inside it refused by its text.
    let (protected, off) = guard::protected_on_pc(&own(svc), svc.protect_system);
    let world = world(svc, protected, cwd.clone());
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBELINK_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBELINK_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBELINK_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBELINK_DEV_PANIC"),
        }
        line(p, &cwd)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, svc))
}

// ---------- the command line, typed ----------

/// A command line VibeLink takes, beyond what the table says (`help` and `version` are core's).
enum Line {
    Core,
    Adapters { private: bool, limit: usize },
    Check(Look),
    Watch(WatchArgs),
    /// `start watch ...`: the watch's arguments and its line for the copy (`cli_core::command_line`).
    Start(WatchArgs, Vec<OsString>),
    Detached { id: String, file: PathBuf, args: WatchArgs },
    Status(OsString),
    Stop(String),
    Runs(usize),
}

/// Which adapter, and whether the private values are asked for.
#[derive(Clone, Debug)]
struct Look {
    adapter: Option<String>,
    private: bool,
}

impl Look {
    /// How private values are written: masked unless `--private`; a portal's path never.
    fn show(&self) -> Show {
        Show { ids: self.private, url_paths: false }
    }
}

#[derive(Clone, Debug)]
struct WatchArgs {
    look: Look,
    for_ms: u64,
    every_ms: u64,
}

/// A text option's value: at most `cap` characters, none below U+0020 (no adapter name holds one:
/// such a value names nothing). None when not given.
fn text_value(p: &core::Parsed, option: &str, cap: usize, sentence: &str) -> Result<Option<String>, Usage> {
    let Some(v) = p.str(option)? else { return Ok(None) };
    if v.chars().count() > cap || v.chars().any(|c| c < ' ') {
        return Err(core::usage(&APP, Some(p.started_by().unwrap_or(p.name())), sentence, Some(OsStr::new(v))));
    }
    Ok(Some(v.to_string()))
}

/// The parsed line as VibeLink's own (`prepare`): what the table cannot say.
fn line(p: &core::Parsed, cwd: &Path) -> Result<Line, Usage> {
    let number = |o: &str| p.number(o).unwrap_or_default() as usize;
    let look = || -> Result<Look, Usage> {
        Ok(Look { adapter: text_value(p, "--adapter", ADAPTER_CAP, "--adapter takes an adapter's name, index or GUID: at most 256 characters, none of them below U+0020.")?, private: p.flag("--private") })
    };
    Ok(match p.name() {
        "adapters" => Line::Adapters { private: p.flag("--private"), limit: number("--limit") },
        "check" => Line::Check(look()?),
        "watch" => {
            let ms = |o: &str, default: u64| p.duration(o).map_or(default, |d| d.as_millis() as u64);
            let a = WatchArgs { look: look()?, for_ms: ms("--for", 1_800_000), every_ms: ms("--every", EVERY_MS) };
            match p.started_by() {
                Some(CHILD) => {
                    let v = &p.via_args;
                    let id = v.first().and_then(|s| s.to_str()).filter(|s| cli_runs::is_id(s)).map(str::to_string);
                    let Some(id) = id else { return Err(core::usage(&APP, Some(CHILD), "The background run was started with arguments it cannot read.", None)) };
                    Line::Detached { id, file: PathBuf::from(&v[1]), args: a }
                }
                Some(_) => Line::Start(a, core::command_line(p, cwd)),
                None => Line::Watch(a),
            }
        }
        "status" => Line::Status(p.args[0].clone()),
        // The table's run-id type has judged it.
        "stop" => Line::Stop(p.arg_str(0)?.unwrap_or_default().to_string()),
        "runs" => Line::Runs(number("--limit")),
        _ => Line::Core,
    })
}

/// What the command came to.
fn body(l: Line, call: &Call, svc: &Services) -> Outcome<J> {
    // The background runs live in VibeLink's own runs folder (local data): one that is not on this
    // PC is refused before anything there is opened.
    if matches!(l, Line::Start(..) | Line::Detached { .. } | Line::Status(_) | Line::Stop(_) | Line::Runs(_))
        && let Err(f) = own_data_here(svc)
    {
        return Outcome::fail(f);
    }
    // A portable copy's VibeLink-data that is a link, or that has a link as its config or local, is
    // refused for every command that uses the runs folder: the run machinery would go through it.
    if matches!(l, Line::Detached { .. } | Line::Status(_) | Line::Stop(_) | Line::Runs(_))
        && let Some(link) = svc.portable.as_deref().and_then(crate::portable::data_link)
    {
        return Outcome::fail(link_refusal(&link));
    }
    let r = match l {
        // core answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Adapters { private, limit } => adapters_cmd(private, limit, svc),
        Line::Check(look) => return check_cmd(&look, call, svc),
        Line::Watch(a) => return watch_now(&a, svc),
        Line::Start(a, copy) => start_watch(&a, copy, call, svc),
        Line::Detached { id, file, args } => return detached(id, file, &args, svc),
        Line::Status(arg) => status(&arg, svc),
        Line::Stop(id) => return stop(&id, svc),
        Line::Runs(limit) => runs(limit, svc),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `--report`, `start --out`) are core's: checked before the command runs,
// written with the guard's writers. VibeLink judges only the run files it reads (`status <file>`,
// a recorded place: `check`, the path rule's text test) and the run file's place as a
// background copy takes it (`run_file_place`). It remembers no places, so a share path passes
// only on a server with a drive letter mapped to it.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// The folders nothing is written into: VibeLink's own that are on this PC (the guard opens them
/// to compare), and when elevated the system's. An own folder off this PC is never opened: an
/// output inside it is refused by its text (`cli_core::off_pc_refusal`).
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own(svc), svc.protect_system).0
}

/// The world core judges a line in, with `protected` as the folders no output may go into.
fn world(svc: &Services, protected: Protected, cwd: PathBuf) -> core::World<'_> {
    core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd }
}

// ---------- VibeLink's own folders off this PC (a profile kept on a server) ----------
//
// Judged by the shared helpers (`cli_guard::on_this_pc`, `protected_on_pc`, `inside_by_share`;
// `cli_core::off_pc_refusal`, `PROFILE_OFF_PC`): a folder that is not on this PC is never opened.

/// VibeLink's own folders: settings, local data, and the other place they could be (installed or
/// portable), so an output goes into neither.
fn own(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The refusal of a command that needs VibeLink's own data folder (its runs folder) when it is not
/// on this PC; nothing there is opened.
fn own_data_here(svc: &Services) -> Result<(), Failure> {
    if guard::on_this_pc(&svc.paths.local_data) {
        return Ok(());
    }
    Err(Failure::refused("VibeLink's own data folder is not on this PC (a profile kept on a server), so it was not opened.", PROFILE_OFF_PC).with_path(&svc.paths.local_data))
}

/// The refusal of a command that needs a portable copy's folders when its `VibeLink-data`, or
/// `config` or `local` in it, is a link (`link`, as `portable::data_link` names it); the folder
/// that is the link is named, and nothing there is opened.
fn link_refusal(link: &Path) -> Failure {
    let name = link.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let what = if name == crate::portable::DATA { "VibeLink-data beside the exe".to_string() } else { format!("The {name} folder in VibeLink-data beside the exe") };
    Failure::refused(format!("{what} leads elsewhere through a link, which the command line never follows, so nothing was done."), "link").with_path(link)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a file VibeLink reads.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibeLink writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A file read as input (a run file), already through the path rule: the guard's capped reader.
fn read_input(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", "There is no such run file.").with_path(p),
            R::Io(io) => Failure::new("io", "The run file could not be read.").with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused("That file is too big to be a run file.", "too_big").with_path(p),
            R::Device => Failure::refused("That names a device, not a file, so it is no run file.", "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused("That name leads elsewhere, so it is no run file.", e.word()).with_path(p),
            R::NotAFile => Failure::refused("That is not a file, so it is no run file.", "not_a_file").with_path(p),
        }
    })
}

// ---------- the location gate ----------

/// The consent store's key for location, under HKLM and HKCU alike.
const CONSENT_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location";

/// A `Value` of the location consent store (`Services::consent`): the registry read only
/// (RegGetValueW, a string of at most 63 characters), None for anything else.
fn consent_value(hklm: bool, sub: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key: Vec<u16> = if sub.is_empty() { CONSENT_KEY.to_string() } else { format!("{CONSENT_KEY}\\{sub}") }.encode_utf16().chain([0]).collect();
    let value: Vec<u16> = "Value".encode_utf16().chain([0]).collect();
    let mut buf = [0u16; 64];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: NUL-terminated key and value names, a buffer of the size given; RRF_RT_REG_SZ makes
    // Windows NUL-terminate the string it copies.
    let r = unsafe { RegGetValueW(if hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER }, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
    if r != 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..n]).ok()
}

/// The location gate, before any WLAN call (VibeWiFi's): Windows' location consent as the
/// registry holds it, read only. Off for the PC (HKLM), for this user, for desktop apps
/// (`NonPackaged`, HKLM or HKCU), or for this exe itself (its own `NonPackaged` entry, its path
/// with `#` for `\\`): why, and no WLAN call is made. Allowed, missing or unreadable: None (a
/// refusal Windows answers then is the window's `Wifi::Denied`, read where the window reads it).
fn location_gate(svc: &Services) -> Option<&'static str> {
    let deny = |hklm: bool, sub: &str, what: &'static str| (svc.consent)(hklm, sub).filter(|v| v.eq_ignore_ascii_case("Deny")).map(|_| what);
    let own = svc.exe.as_ref().map(|e| format!("NonPackaged\\{}", e.to_string_lossy().replace('\\', "#")));
    deny(true, "", "location services are off for this PC")
        .or_else(|| deny(false, "", "location access is off for this user"))
        .or_else(|| deny(true, "NonPackaged", "location access is off for desktop apps"))
        .or_else(|| deny(false, "NonPackaged", "location access is off for desktop apps"))
        .or_else(|| own.and_then(|k| deny(false, &k, "location access is off for this program")))
}

// ---------- adapters ----------

/// The adapters the window offers, or Windows' refusal to list them.
fn offered(svc: &Services) -> Result<Vec<Adapter>, Failure> {
    svc.net.adapters().map(adapter::offerable).map_err(|e| Failure::new("io", "Windows did not list the network adapters.").with_state("adapters_unread").with_detail(said(&e)))
}

/// The adapter to check: the one `--adapter` names (an interface index, a GUID, or its name in
/// Windows in any case: two of that name are refused, never the first taken), else the one the
/// default route goes through, else the first that is up, else the first; and how it was chosen.
fn pick(list: &[Adapter], want: Option<&str>, best: Option<u32>) -> Result<(Adapter, &'static str), Failure> {
    if list.is_empty() {
        return Err(Failure::new("not_found", "Windows lists no network adapter VibeLink can check.").with_state("no_adapter"));
    }
    let Some(w) = want else {
        if let Some(a) = best.and_then(|b| list.iter().find(|a| a.index == b)) {
            return Ok((a.clone(), "default_route"));
        }
        return Ok(match list.iter().find(|a| a.up) {
            Some(a) => (a.clone(), "first_up"),
            None => (list[0].clone(), "first"),
        });
    };
    let w = w.trim();
    let by_index = w.parse::<u32>().ok().filter(|_| w.bytes().all(|b| b.is_ascii_digit())).and_then(|i| list.iter().find(|a| a.index == i));
    let bare = |g: &str| g.trim_matches(|c| c == '{' || c == '}').to_ascii_uppercase();
    let by_guid = || list.iter().find(|a| !a.guid.is_empty() && bare(&a.guid) == bare(w));
    if let Some(a) = by_index.or_else(by_guid) {
        return Ok((a.clone(), "option"));
    }
    let named: Vec<&Adapter> = list.iter().filter(|a| !a.name.is_empty() && a.name.to_lowercase() == w.to_lowercase()).collect();
    match named.as_slice() {
        [one] => Ok(((*one).clone(), "option")),
        [] => Err(Failure::new("not_found", "No network adapter on this computer has that name, index or GUID.").with_state("no_such_adapter").with_value(OsStr::new(w))),
        many => Err(Failure::refused("More than one network adapter has that name, so none was picked; pick one by its index.", "ambiguous")
            .with_value(OsStr::new(w))
            .with_items(many.iter().map(|a| obj! { "index" => a.index, "name" => a.name.as_str(), "description" => a.desc.as_str() }).collect())),
    }
}

fn medium_word(m: Medium) -> &'static str {
    match m {
        Medium::Ethernet => "ethernet",
        Medium::WiFi => "wifi",
        Medium::Other => "other",
    }
}

/// Keys for hardware addresses: `n1`, `n2`, ... in the order each is first seen, never made
/// from the address; at most `KEYS_MAX` (an address past them has none).
#[derive(Default)]
struct Keys {
    map: HashMap<Mac, u32>,
}

impl Keys {
    fn key(&mut self, m: &Mac) -> Option<String> {
        let next = self.map.len() as u32 + 1;
        if let Some(k) = self.map.get(m) {
            return Some(format!("n{k}"));
        }
        if next > KEYS_MAX {
            return None;
        }
        self.map.insert(*m, next);
        Some(format!("n{next}"))
    }
}

/// The private values left out without `--private`.
fn withheld(private: bool) -> J {
    core::withheld(private, &["mac", "bssid", "ipv6", "guid"])
}

/// An engine sentence as a document gives it: cleaned of invisible characters, white space made
/// one space, at most `TEXT_CAP` characters (the rebuild of a run file takes exactly this form).
fn said(s: &str) -> String {
    crate::text::clean_max(s, TEXT_CAP)
}

fn adapters_cmd(private: bool, limit: usize, svc: &Services) -> Result<J, Failure> {
    let list = offered(svc)?;
    let best = svc.net.best_interface().filter(|b| list.iter().any(|a| a.index == *b));
    let show = Show { ids: private, url_paths: false };
    let mut keys = Keys::default();
    let rows: Vec<J> = list
        .iter()
        .map(|a| {
            let mut j = obj! {
                "index" => a.index,
                "name" => a.name.as_str(),
                "description" => a.desc.as_str(),
                "medium" => medium_word(a.medium),
                "hardware" => a.hardware,
                "up" => a.up,
                "speed_bps" => a.speed,
                "mac" => a.mac.map(|m| show.mac(&m)),
                "mac_key" => a.mac.and_then(|m| keys.key(&m)),
                "vendor" => a.mac.and_then(|m| show.maker(&m)),
                "default_route" => Some(a.index) == best,
            };
            if private {
                j.set("guid", a.guid.as_str());
            }
            j
        })
        .collect();
    let n = list.len();
    let mut s = format!("{n} adapter{}", if n == 1 { "" } else { "s" });
    match list.iter().find(|a| Some(a.index) == best) {
        Some(a) => s.push_str(&format!("; the default route goes through {} (index {}).", core::clean_name(&a.name, 64), a.index)),
        None => s.push_str("; no default route."),
    }
    let (kept, total, cut) = core::cap_list(rows, limit);
    Ok(J::result(s, vec![("adapters", J::Arr(kept)), ("adapters_total", J::from(total)), ("more", J::from(cut)), ("default", J::from(best)), ("withheld", withheld(private))]))
}

// ---------- check ----------

/// One check: the adapter, how it was picked, what was read, the rows and the verdict.
struct Run {
    adapter: Adapter,
    chosen_by: &'static str,
    basics: Basics,
    gw: Option<GwRead>,
    dns: Option<DnsRead>,
    time: Option<TimeRead>,
    net: Option<NetRead>,
    layers: Vec<Layer>,
    verdict: Verdict,
    answered: (usize, usize),
    /// When every layer had answered, ms since 1970.
    checked_ms: i64,
}

/// The Switch row here: not asked (Listen is the window's), an Info row as the window's idle one
/// is, so the verdict and the count treat it alike; the document says needs_admin.
fn switch_layer() -> Layer {
    Layer::new(LayerId::Switch, State::Info, SWITCH_LINE)
}

/// One check on the adapter `look` names (or the default), as the window's run: the basics (no
/// WLAN call when the location gate says no), then the gateway, DNS, time and internet probes at
/// once when the link is up, then the rows (`layers::rows`), built through `look`'s `Show`.
fn check_once(look: &Look, svc: &Services) -> Result<Run, Failure> {
    let list = offered(svc)?;
    let (a, chosen_by) = pick(&list, look.adapter.as_deref(), svc.net.best_interface())?;
    let gate = if a.medium == Medium::WiFi { location_gate(svc) } else { None };
    let net = &*svc.net;
    let basics = net.basics(&a, &list, gate.is_none());
    let (gw, dns, time, web) = if basics.link_up() && !basics.gone() {
        let b = &basics;
        let v6 = b.has_global6();
        std::thread::scope(|s| {
            let gw = s.spawn(|| net.gateway(b));
            let dns = s.spawn(|| net.dns(b));
            let time = s.spawn(|| net.time());
            let web = s.spawn(move || net.internet(v6));
            (gw.join().ok(), dns.join().ok(), time.join().ok(), web.join().ok())
        })
    } else {
        (None, None, None, None)
    };
    let checked_ms = svc.now();
    let local = svc.local;
    let clock = move |t: i64| local(t);
    let probes = layers::Probes { gw: gw.as_ref(), dns: dns.as_ref(), time: time.as_ref(), net: web.as_ref() };
    let rows = layers::rows(&basics, probes, &switch_layer, checked_ms.div_euclid(1000), &clock, look.show());
    let verdict = verdict::verdict(&rows, layers::ipv6_works(web.as_ref()));
    let answered = verdict::answered(&rows, false);
    Ok(Run { adapter: a, chosen_by, basics, gw, dns, time, net: web, layers: rows, verdict, answered, checked_ms })
}

fn state_word(s: State) -> &'static str {
    match s {
        State::Ok => "ok",
        State::Info => "info",
        State::Warn => "warn",
        State::Fail => "fail",
        State::Skipped => "skipped",
        // A check waits for every probe, so a row still checking is never written; unknown if so.
        State::Unknown | State::Checking => "unknown",
    }
}

fn verdict_word(s: State) -> &'static str {
    match s {
        State::Ok | State::Info => "ok",
        State::Warn => "warn",
        State::Fail => "fail",
        _ => "unknown",
    }
}

fn layer_word(id: LayerId) -> &'static str {
    match id {
        LayerId::Link => "link",
        LayerId::Switch => "switch",
        LayerId::Wifi => "wifi",
        LayerId::Ip => "ipv4",
        LayerId::Ipv6 => "ipv6",
        LayerId::Gateway => "gateway",
        LayerId::Dns => "dns",
        LayerId::Time => "time",
        LayerId::Internet => "internet",
    }
}

/// What a layer needs that this command line does not do: location access (the Wi-Fi details),
/// administrator rights (the switch).
fn needs_of(l: &Layer, b: &Basics) -> Option<&'static str> {
    match l.id {
        LayerId::Switch => Some("listen"),
        LayerId::Wifi if matches!(b.wifi, Some(Wifi::Denied)) => Some("location"),
        _ => None,
    }
}

fn layer_json(l: &Layer, b: &Basics) -> J {
    let needs = needs_of(l, b);
    let state = if l.id == LayerId::Switch { "needs_admin" } else { state_word(l.state) };
    let details: Vec<J> = l.sections.iter().flat_map(|s| s.pairs.iter().map(move |p| obj! { "section" => s.title.as_str(), "key" => said(&p.key), "value" => said(&p.value) })).collect();
    let (kept, total, _) = core::cap_list(details, DETAILS_LISTED);
    obj! {
        "id" => layer_word(l.id),
        "name" => l.id.name(),
        "state" => state,
        "line" => said(&l.line),
        "value" => (!l.value.is_empty()).then(|| said(&l.value)),
        "say" => l.say.as_deref().map(said),
        "notes" => J::Arr(l.notes.iter().map(|n| J::from(said(n))).collect()),
        "needs" => needs,
        "details" => J::Arr(kept),
        "details_total" => total,
    }
}

fn r2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn us_ms(us: u32) -> f64 {
    r2(us as f64 / 1000.0)
}

fn dad_word(d: Dad) -> &'static str {
    match d {
        Dad::Preferred => "preferred",
        Dad::Deprecated => "deprecated",
        Dad::Tentative => "tentative",
        Dad::Duplicate => "duplicate",
        Dad::Invalid => "invalid",
    }
}

fn link_json(b: &Basics) -> J {
    let l = &b.link;
    let error = [l.connected.as_ref().err(), l.duplex.as_ref().err(), l.max_bps.as_ref().err()].into_iter().flatten().next().map(|e| said(e));
    obj! {
        "connected" => l.connected.clone().ok().flatten(),
        "rx_bps" => l.rx_bps,
        "tx_bps" => l.tx_bps,
        "duplex" => match &l.duplex { Ok(Duplex::Full) => Some("full"), Ok(Duplex::Half) => Some("half"), _ => None },
        "top_bps" => l.max_bps.clone().ok().flatten(),
        "autoneg" => l.autoneg,
        "mtu" => l.mtu,
        "nic_vlan" => b.nic_vlan.filter(|v| *v != 0).map(u32::from),
        "error" => error,
    }
}

fn band_word(freq: Option<u32>, channel: Option<u32>) -> Option<&'static str> {
    let b = freq.and_then(wifi::band).or_else(|| channel.and_then(wifi::band_of_channel))?;
    Some(match b {
        "2.4 GHz" => "2.4",
        "5 GHz" => "5",
        _ => "6",
    })
}

fn wifi_json(b: &Basics, show: Show, keys: &mut Keys) -> J {
    let Some(w) = &b.wifi else { return J::Null };
    let blank = |needs: Option<&str>, connected: Option<bool>, error: Option<String>| {
        obj! {
            "needs" => needs, "connected" => connected, "ssid" => J::Null, "hidden" => J::Null, "bssid" => J::Null, "bssid_key" => J::Null, "vendor" => J::Null,
            "band" => J::Null, "channel" => J::Null, "signal_dbm" => J::Null, "quality_pct" => J::Null, "rx_kbps" => J::Null, "tx_kbps" => J::Null, "phy" => J::Null, "security" => J::Null, "error" => error,
        }
    };
    match w {
        Wifi::Denied => blank(Some("location"), None, None),
        Wifi::NoService(e) | Wifi::Failed(e) => blank(None, None, Some(said(e))),
        Wifi::NotConnected { .. } => blank(None, Some(false), None),
        Wifi::Connected(i) => obj! {
            "needs" => J::Null,
            "connected" => true,
            "ssid" => (!i.ssid.is_empty()).then(|| i.ssid.clone()),
            "hidden" => i.ssid.is_empty(),
            "bssid" => show.mac(&i.bssid),
            "bssid_key" => keys.key(&i.bssid),
            "vendor" => show.maker(&i.bssid),
            "band" => band_word(i.freq_khz, i.channel),
            "channel" => i.channel,
            "signal_dbm" => i.rssi,
            "quality_pct" => i.quality,
            "rx_kbps" => i.rx_kbps,
            "tx_kbps" => i.tx_kbps,
            "phy" => wifi::phy_text(i.phy),
            "security" => format!("{} · {}", wifi::auth_text(i.auth), wifi::cipher_text(i.cipher)),
            "error" => J::Null,
        },
    }
}

fn ipv4_json(b: &Basics, svc: &Services) -> J {
    let Ok(r) = &b.ip else { return J::Null };
    let usable = b.v4();
    obj! {
        "address" => usable.map(|(a, _)| a.to_string()),
        "prefix" => usable.map(|(_, p)| u32::from(p)),
        "dhcp" => r.dhcp_enabled,
        "dhcp_server" => r.dhcp_server.map(|s| s.to_string()),
        "lease_obtained" => r.lease.and_then(|(got, _)| svc.iso(got.saturating_mul(1000))),
        "lease_expires" => r.lease.and_then(|(_, exp)| svc.iso(exp.saturating_mul(1000))),
        "dns_suffix" => (!r.dns_suffix.is_empty()).then(|| said(&r.dns_suffix)),
        "addresses" => J::Arr(r.v4.iter().take(ADDRESSES_LISTED).map(|a| obj! { "address" => a.addr.to_string(), "prefix" => u32::from(a.prefix), "state" => dad_word(a.dad) }).collect()),
    }
}

fn ipv6_json(b: &Basics, show: Show) -> J {
    let Ok(r) = &b.ip else { return J::Null };
    obj! {
        "enabled" => r.ipv6_enabled,
        "addresses" => J::Arr(r.v6.iter().take(ADDRESSES_LISTED).map(|a| obj! { "address" => show.ip6(&a.addr), "prefix" => u32::from(a.prefix), "origin" => a.origin_words(), "state" => dad_word(a.dad) }).collect()),
        "addresses_total" => r.v6.len(),
        "router" => r.gateways6.first().map(|g| show.ip6(g)),
        "dhcpv6_server" => r.dhcpv6_server.map(|s| show.ip6(&s)),
    }
}

/// Echoes as numbers: sent, answered, loss, round trips (ms).
fn pings_json(e: &[Echo]) -> J {
    let rtts: Vec<u32> = e.iter().filter_map(|x| if let Echo::Reply(u) = x { Some(*u) } else { None }).collect();
    let rtt = if rtts.is_empty() {
        J::Null
    } else {
        let avg = rtts.iter().map(|&x| u64::from(x)).sum::<u64>() / rtts.len() as u64;
        obj! { "min" => us_ms(*rtts.iter().min().unwrap_or(&0)), "avg" => us_ms(avg as u32), "max" => us_ms(*rtts.iter().max().unwrap_or(&0)) }
    };
    obj! { "sent" => e.len(), "answered" => rtts.len(), "loss_pct" => core::pct((e.len() - rtts.len()) as u64, e.len() as u64), "rtt_ms" => rtt }
}

fn gateway_json(g: Option<&GwRead>, show: Show, keys: &mut Keys) -> J {
    let Some(g) = g else { return J::Null };
    let v6 = g.v6.as_ref().map(|p| {
        let n = p.echoes.iter().filter(|e| matches!(e, Echo::Reply(_))).count();
        obj! { "address" => show.ip(&p.addr), "sent" => p.echoes.len(), "answered" => n }
    });
    let Some(p) = &g.v4 else {
        return obj! { "address" => J::Null, "answers_arp" => J::Null, "arp_error" => J::Null, "mac" => J::Null, "mac_key" => J::Null, "vendor" => J::Null, "pings" => J::Null, "ipv6_router" => v6.unwrap_or(J::Null) };
    };
    let mac = match &p.arp {
        Some(Ok(Arp::Answered(m))) => Some(*m),
        _ => None,
    };
    obj! {
        "address" => show.ip(&p.addr),
        "answers_arp" => match &p.arp { Some(Ok(a)) => Some(matches!(a, Arp::Answered(_))), _ => None },
        "arp_error" => match &p.arp { Some(Err(e)) => Some(said(e)), _ => None },
        "mac" => mac.map(|m| show.mac(&m)),
        "mac_key" => mac.and_then(|m| keys.key(&m)),
        "vendor" => mac.and_then(|m| show.maker(&m)),
        "pings" => pings_json(&p.echoes),
        "ipv6_router" => v6.unwrap_or(J::Null),
    }
}

/// One DNS answer as numbers and words.
fn answer_json(server: J, a: &Answer) -> J {
    let (result, rcode, addrs, ms, tries, error) = match a {
        Answer::Reply { reply, us, tries } => ("answer", Some(reply.rcode), reply.addrs.iter().map(|x| J::from(x.to_string())).collect(), Some(us_ms(*us)), Some(u32::from(*tries)), None),
        Answer::Timeout => ("timeout", None, Vec::new(), None, None, None),
        Answer::Failed(e) => ("failed", None, Vec::new(), None, None, Some(said(e))),
    };
    obj! {
        "server" => server,
        "result" => result,
        "works" => a.works(),
        "rcode" => rcode.map(u32::from),
        "rcode_name" => rcode.map(dns::rcode_name),
        "answer" => J::Arr(addrs),
        "ms" => ms,
        "tries" => tries,
        "error" => error,
    }
}

fn dns_json(d: Option<&DnsRead>, show: Show) -> J {
    let Some(d) = d else { return J::Null };
    let resolver = match &d.system {
        Ok((a, us)) => obj! { "works" => !a.is_empty(), "answer" => J::Arr(a.iter().map(|x| J::from(show.ip(x))).collect()), "ms" => us_ms(*us), "error" => J::Null },
        Err(e) => obj! { "works" => false, "answer" => J::Arr(Vec::new()), "ms" => J::Null, "error" => said(e) },
    };
    obj! {
        "servers" => J::Arr(d.servers.iter().map(|(s, a)| answer_json(J::from(show.ip(s)), a)).collect()),
        "resolver" => resolver,
        "reference" => answer_json(J::from(dns::REFERENCE.to_string()), &d.reference),
    }
}

fn time_json(t: Option<&TimeRead>, show: Show) -> J {
    let Some(t) = t else { return J::Null };
    // The layer's own forms: the server, and the probe's words with the server as shown.
    let server = layers::server_text(&t.source.server, show).0;
    let (offset, rtt, stratum, leap, kiss, error) = match &t.reply {
        Ok(Reply::Time { offset, delay, stratum, leap, .. }) => (Some(r2(offset * 1000.0)), Some(r2(delay * 1000.0)), Some(u32::from(*stratum)), Some(u32::from(*leap)), None, None),
        Ok(Reply::Kiss(code)) => (None, None, None, None, Some(said(code)), None),
        Err(e) => (None, None, None, None, None, Some(said(&layers::time_error(e, t, show)))),
    };
    obj! { "server" => said(&server), "why" => said(&t.source.why), "offset_ms" => offset, "round_trip_ms" => rtt, "stratum" => stratum, "leap" => leap, "kiss" => kiss, "error" => error }
}

/// One internet answer as words and numbers; a portal's URL never (its host is beside it).
fn web_json(o: &Web) -> J {
    let (result, ms, status, error) = match o {
        Web::Online { ms } => ("online", Some(*ms), None, None),
        Web::Portal { status, .. } => ("portal", None, Some(u32::from(*status)), None),
        Web::Unexpected { status } => ("unexpected", None, Some(u32::from(*status)), None),
        Web::Failed(e) => ("failed", None, None, Some(said(e))),
    };
    obj! { "result" => result, "ms" => ms, "status" => status, "error" => error }
}

/// Whether a URL holds more than its scheme and host (a path past "/", a query, a fragment).
fn has_path(u: &str) -> bool {
    let after = u.find("://").map_or(u, |i| &u[i + 3..]);
    after.find(['/', '?', '#']).is_some_and(|i| &after[i..] != "/")
}

fn internet_json(n: Option<&NetRead>) -> J {
    let Some(n) = n else { return J::Null };
    let portal = [Some(&n.v4), n.v6.as_ref()].into_iter().flatten().find_map(|o| if let Web::Portal { url, .. } = o { Some(url.clone()) } else { None });
    let url = portal.clone().flatten();
    obj! {
        "v4" => web_json(&n.v4),
        "v6" => n.v6.as_ref().map(web_json),
        "portal" => portal.is_some(),
        "portal_host" => url.as_deref().map(http::url_host),
        "path_hidden" => url.as_deref().is_some_and(has_path),
    }
}

/// A check as `check` answers it.
fn check_json(r: &Run, look: &Look, svc: &Services) -> J {
    let show = look.show();
    let mut keys = Keys::default();
    let a = &r.adapter;
    let mut adapter = obj! {
        "index" => a.index,
        "name" => a.name.as_str(),
        "description" => a.desc.as_str(),
        "medium" => medium_word(a.medium),
        "hardware" => a.hardware,
        "up" => a.up,
        "mac" => a.mac.map(|m| show.mac(&m)),
        "mac_key" => a.mac.and_then(|m| keys.key(&m)),
        "vendor" => a.mac.and_then(|m| show.maker(&m)),
    };
    if look.private {
        adapter.set("guid", a.guid.as_str());
    }
    adapter.set("chosen_by", r.chosen_by);
    let gateway = gateway_json(r.gw.as_ref(), show, &mut keys);
    let wifi = wifi_json(&r.basics, show, &mut keys);
    let v = &r.verdict;
    J::result(
        said(&v.text),
        vec![
            ("adapter", adapter),
            ("verdict", obj! { "state" => verdict_word(v.state), "text" => said(&v.text), "notes" => J::Arr(v.notes.iter().map(|n| J::from(said(n))).collect()) }),
            ("layers", J::Arr(r.layers.iter().map(|l| layer_json(l, &r.basics)).collect())),
            ("answered", obj! { "done" => r.answered.0, "of" => r.answered.1 }),
            ("checked", J::from(svc.iso(r.checked_ms))),
            ("link", link_json(&r.basics)),
            ("wifi", wifi),
            ("ipv4", ipv4_json(&r.basics, svc)),
            ("ipv6", ipv6_json(&r.basics, show)),
            ("gateway", gateway),
            ("dns", dns_json(r.dns.as_ref(), show)),
            ("time", time_json(r.time.as_ref(), show)),
            ("internet", internet_json(r.net.as_ref())),
        ],
    )
}

/// The window's report (Save report: `report::build`, CRLF lines) of a check, from its masked
/// rows: whatever the JSON withholds, the file withholds too.
fn report_text(r: &Run, svc: &Services) -> String {
    let when = (svc.local)(r.checked_ms.div_euclid(1000));
    crate::host::clipboard_text(&crate::report::build(&r.adapter.label(), &when, &r.verdict, &r.layers, &[], crate::VERSION))
}

fn check_cmd(look: &Look, call: &Call, svc: &Services) -> Outcome<J> {
    let r = match check_once(look, svc) {
        Ok(r) => r,
        Err(f) => return Outcome::fail(f),
    };
    let mut result = check_json(&r, look, svc);
    let mut error = None;
    if let Some(out) = call.file("--report") {
        let shown = out.path.shown();
        match call.write("--report", report_text(&r, svc).as_bytes()) {
            Ok(()) => result.set("report_file", core::lossy_os(shown.as_os_str()).0),
            Err(inner) => error = Some(Failure { state: inner.state, detail: inner.detail, ..Failure::new("partial", "The check is done, but its report file could not be written.").with_path(&shown) }),
        }
    }
    result.set("withheld", withheld(look.private));
    Outcome { result: Some(result), error }
}

// ---------- watch ----------

/// A watch's answer as it stands: the numbers and words only, from which `json` writes the
/// document and `summary` the summary (also when `status` rebuilds it from a run file).
#[derive(Clone, Debug, PartialEq)]
struct Report {
    state: Option<RunState>,
    run: Option<RunMeta>,
    adapter: AdapterRow,
    from: String,
    /// Where the window ended: the planned end of a finished watch, the moment a stop was seen,
    /// the last save of one still going (or of one whose process died or failed).
    to: String,
    planned_to: String,
    every_ms: u64,
    notices: bool,
    checks: Vec<CheckRow>,
    checks_total: u64,
    /// The checks that found a fault and the first of them, counted past the ones listed.
    faults_total: u64,
    first_fault: Option<CheckRow>,
    /// Checks changes would have made past the hourly cap.
    checks_skipped: u64,
    last: Option<CheckRow>,
    downs: Vec<DownSpan>,
    downs_total: u64,
    down_since: Option<String>,
    events: Vec<EventRow>,
    events_total: u64,
    changes: Vec<ChangeRow>,
    changes_total: u64,
    private: bool,
    /// The run's process ended before it finished (settled, error `ended_unfinished`).
    unfinished: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: String,
}

#[derive(Clone, Debug, PartialEq, Default)]
struct AdapterRow {
    index: u32,
    name: String,
    description: String,
    medium: &'static str,
}

#[derive(Clone, Debug, PartialEq)]
struct CheckRow {
    at: String,
    trigger: &'static str,
    state: &'static str,
    /// The broken layer the verdict names (a fault), as a word of `LAYER_IDS`.
    layer: Option<&'static str>,
    text: String,
}

#[derive(Clone, Debug, PartialEq)]
struct DownSpan {
    from: String,
    to: Option<String>,
    ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct EventRow {
    at: String,
    kind: &'static str,
    detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct ChangeRow {
    at: String,
    layer: &'static str,
    from_state: &'static str,
    to_state: &'static str,
    line: String,
}

/// How long between two RFC 3339 times this app wrote (their offsets are in them).
fn span_ms(a: &str, b: &str) -> Option<i64> {
    Some(iso_unix_ms(b)? - iso_unix_ms(a)?)
}

/// An RFC 3339 time as VibeLink writes it (`2026-11-24T14:00:00+01:00`, with or without `.mmm`)
/// as ms since 1970; None for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() < 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let (ms, rest) = if b[19] == b'.' { (num(20..23)?, 23) } else { (0, 19) };
    let off = s.get(rest..)?;
    let ob = off.as_bytes();
    if ob.len() != 6 || !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (off.get(1..3)?.parse::<i64>().ok()?, off.get(4..6)?.parse::<i64>().ok()?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000 + ms)
}

/// "10 min", "1 h 30 min", "45 s": a window's length in a summary.
fn words_for(ms: u64) -> String {
    let s = ms / 1000;
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", (s + 30) / 60)
    } else {
        let (h, m) = (s / 3600, (s % 3600 + 30) / 60);
        if m == 0 || m == 60 { format!("{} h", h + u64::from(m == 60)) } else { format!("{h} h {m} min") }
    }
}

/// "14:07" of a time this app wrote.
fn hh_mm(iso: &str) -> &str {
    iso.get(11..16).unwrap_or("")
}

/// A layer's name by its code (`LAYER_IDS`), for a summary.
fn layer_name(code: &str) -> &'static str {
    match code {
        "link" => "Link",
        "switch" => "Switch",
        "wifi" => "Wi-Fi",
        "ipv4" => "IPv4",
        "ipv6" => "IPv6",
        "gateway" => "Gateway",
        "dns" => "DNS",
        "time" => "Time",
        _ => "Internet",
    }
}

/// A check's verdict in fixed words, from its state and the broken layer's code.
fn verdict_words(state: &str, layer: Option<&str>) -> String {
    match (state, layer) {
        ("ok", _) => "everything worked".into(),
        ("warn", _) => "everything answered, with warnings".into(),
        ("fail", Some(l)) => format!("{} was broken", layer_name(l)),
        ("fail", None) => "something was broken".into(),
        _ => "not everything could be checked".into(),
    }
}
fn times(n: u64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => format!("{n} times"),
    }
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl Report {
    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        let a = &self.adapter;
        v.push(("adapter", obj! { "index" => a.index, "name" => a.name.as_str(), "description" => a.description.as_str(), "medium" => a.medium }));
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "planned_to" => self.planned_to.as_str(), "every_ms" => self.every_ms }));
        v.push(("notices", J::from(self.notices)));
        let check = |c: &CheckRow| obj! { "at" => c.at.as_str(), "trigger" => c.trigger, "state" => c.state, "layer" => c.layer, "text" => c.text.as_str() };
        v.push(("checks", J::Arr(self.checks.iter().map(check).collect())));
        v.push(("checks_total", J::from(self.checks_total)));
        v.push(("faults_total", J::from(self.faults_total)));
        v.push(("first_fault", self.first_fault.as_ref().map_or(J::Null, check)));
        v.push(("checks_skipped", J::from(self.checks_skipped)));
        v.push(("last", self.last.as_ref().map_or(J::Null, check)));
        v.push((
            "link",
            obj! {
                "downs" => J::Arr(self.downs.iter().map(|d| obj! { "from" => d.from.as_str(), "to" => d.to.as_deref(), "duration_ms" => d.ms }).collect()),
                "downs_total" => self.downs_total,
                "down_since" => self.down_since.as_deref(),
            },
        ));
        v.push(("events", J::Arr(self.events.iter().map(|e| obj! { "at" => e.at.as_str(), "kind" => e.kind, "detail" => e.detail.as_deref() }).collect())));
        v.push(("events_total", J::from(self.events_total)));
        v.push(("changes", J::Arr(self.changes.iter().map(|c| obj! { "at" => c.at.as_str(), "layer" => c.layer, "from_state" => c.from_state, "to_state" => c.to_state, "line" => c.line.as_str() }).collect())));
        v.push(("changes_total", J::from(self.changes_total)));
        let more = self.checks_total > self.checks.len() as u64 || self.events_total > self.events.len() as u64 || self.changes_total > self.changes.len() as u64 || self.downs_total > self.downs.len() as u64;
        v.push(("more", J::from(more)));
        v.push(("withheld", withheld(self.private)));
        J::result(self.summary(), v)
    }

    /// Two to four plain sentences made of numbers, times, states and fixed words ONLY: nothing of
    /// a check's stored text (a run file is anyone's to write, `status` and `runs` rebuild from it),
    /// the verdicts said by their state and the broken layer's code. A run that was stopped, failed
    /// or ended unfinished says so first.
    fn summary(&self) -> String {
        let going = matches!(self.state, Some(RunState::Waiting | RunState::Running));
        let span = words_for(span_ms(&self.from, &self.to).unwrap_or(0).max(0) as u64);
        let head = match self.state {
            Some(RunState::Stopped) => format!("The watch was stopped after {span}"),
            Some(RunState::Failed) if self.unfinished => format!("The watch ended unfinished after {span} (its process ended)"),
            Some(RunState::Failed) => format!("The watch failed after {span}"),
            _ if going => "So far".to_string(),
            _ => format!("Over {span}"),
        };
        if self.checks_total == 0 {
            return if going { "The watch has not checked yet.".into() } else { format!("{head}; it made no check.") };
        }
        let mut s = format!("{head}, {}", plural(self.checks_total, "check", "checks"));
        match &self.first_fault {
            None => s.push_str(": none found a fault."),
            Some(f) => {
                s.push_str(&format!(": {} found a fault, the first at {}", self.faults_total, hh_mm(&f.at)));
                if let Some(l) = f.layer {
                    s.push_str(&format!(" ({})", layer_name(l)));
                }
                s.push('.');
            }
        }
        if self.downs_total > 0 {
            let spans: Vec<String> = self.downs.iter().take(3).map(|d| match d.ms {
                Some(ms) => format!("{} for {}", hh_mm(&d.from), words_for(ms)),
                None => format!("{}, still down", hh_mm(&d.from)),
            }).collect();
            s.push_str(&format!(" The link dropped {} ({}{}).", times(self.downs_total), spans.join(", "), if self.downs_total > 3 { ", ..." } else { "" }));
        }
        if let Some(d) = &self.down_since {
            s.push_str(&format!(" It has been down since {}.", hh_mm(d)));
        }
        if self.checks_skipped > 0 {
            s.push_str(&format!(" {} after changes {} skipped (30 an hour at most).", plural(self.checks_skipped, "check", "checks"), if self.checks_skipped == 1 { "was" } else { "were" }));
        }
        if let Some(l) = &self.last {
            s.push_str(&format!(" The last check ({}): {}.", hh_mm(&l.at), verdict_words(l.state, l.layer)));
        }
        s
    }
    /// A foreground watch's answer: the report without its run state.
    fn json_plain(&self) -> J {
        Report { state: None, run: None, ..self.clone() }.json()
    }
}

/// What two checks are compared by: the link, the IPv4 address and lease, the access point and
/// each row's state and finding (its words: the numbers in it, a round trip or a rate, move at every
/// check and are no change).
#[derive(Clone, Debug, PartialEq)]
struct Snap {
    up: Option<bool>,
    ipv4: Option<String>,
    lease: Option<i64>,
    bssid: Option<Mac>,
    rows: Vec<(LayerId, State, String)>,
    /// Each row's finding without its digits, in the same order.
    shapes: Vec<String>,
}

impl Snap {
    fn of(r: &Run) -> Snap {
        let bssid = match &r.basics.wifi {
            Some(Wifi::Connected(i)) => Some(i.bssid),
            _ => None,
        };
        Snap {
            up: if r.basics.gone() { Some(false) } else { r.basics.link.connected.as_ref().ok().copied().flatten() },
            ipv4: r.basics.v4().map(|(a, p)| format!("{a}/{p}")),
            lease: r.basics.ip.as_ref().ok().and_then(|i| i.lease).map(|(got, _)| got),
            bssid,
            rows: r.layers.iter().map(|l| (l.id, l.state, said(&l.line))).collect(),
            shapes: r.layers.iter().map(|l| l.line.chars().filter(|c| !c.is_ascii_digit()).collect()).collect(),
        }
    }
}

/// A background watch: its id, its run file, and what the machinery needs.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
}

/// The watch under way.
struct Watch<'a> {
    a: &'a WatchArgs,
    svc: &'a Services,
    live: Option<&'a Live>,
    /// The adapter, pinned by its GUID after the first look.
    adapter: Adapter,
    look: Look,
    keys: Keys,
    from_ms: i64,
    to_ms: i64,
    last_ms: i64,
    notices: bool,
    checks: Vec<CheckRow>,
    checks_total: u64,
    /// The checks that found a fault and the first of them, counted past the ones listed.
    faults_total: u64,
    first_fault: Option<CheckRow>,
    last: Option<CheckRow>,
    downs: Vec<DownSpan>,
    downs_total: u64,
    down_since: Option<i64>,
    events: Vec<EventRow>,
    events_total: u64,
    changes: Vec<ChangeRow>,
    changes_total: u64,
    /// The link as last seen (a notice or a check); the last check's snapshot.
    up: Option<bool>,
    snap: Option<Snap>,
    /// A notice gave the link while the check under way ran: newer than what that check read.
    link_noticed: bool,
    /// The first and the last change since the last check.
    pending: Option<(i64, i64)>,
    /// When the window ended (the planned end, or the stop seen); None while it goes on.
    end_ms: Option<i64>,
    /// The hourly cap on checks after changes: when its hour began, the checks in it, those skipped.
    hour: (i64, u32),
    skipped: u64,
    saved_at: Option<i64>,
}

/// A watch made ready: the adapter it watches (for a background one before its copy takes its
/// place, so `start` answers an adapter that is not there itself). One question to Windows, the
/// adapters (nothing is sent); nothing is recorded before the watch begins.
fn begin<'a>(a: &'a WatchArgs, svc: &'a Services, live: Option<&'a Live>) -> Result<Watch<'a>, Failure> {
    let list = offered(svc)?;
    let (adapter, _) = pick(&list, a.look.adapter.as_deref(), svc.net.best_interface())?;
    let look = Look { adapter: Some(adapter.guid.clone()), private: a.look.private };
    let now = svc.now();
    Ok(Watch {
        a,
        svc,
        live,
        adapter,
        look,
        keys: Keys::default(),
        from_ms: now,
        to_ms: now + a.for_ms as i64,
        last_ms: now,
        notices: false,
        checks: Vec::new(),
        checks_total: 0,
        faults_total: 0,
        first_fault: None,
        last: None,
        downs: Vec::new(),
        downs_total: 0,
        down_since: None,
        events: Vec::new(),
        events_total: 0,
        changes: Vec::new(),
        changes_total: 0,
        up: None,
        snap: None,
        link_noticed: false,
        pending: None,
        end_ms: None,
        hour: (now, 0),
        skipped: 0,
        saved_at: None,
    })
}

impl Watch<'_> {
    fn iso(&self, ms: i64) -> String {
        self.svc.iso(ms).unwrap_or_default()
    }

    fn event(&mut self, at: i64, kind: &'static str, detail: Option<String>) {
        self.events_total += 1;
        if self.events.len() < EVENTS_LISTED {
            let detail = detail.map(|d| crate::text::clean_max(&d, DETAIL_CAP));
            self.events.push(EventRow { at: self.iso(at), kind, detail });
        }
    }

    /// The link seen up or down at `at` (a notice, or a check): a drop begins or ends.
    fn link_seen(&mut self, up: bool, at: i64) {
        self.link_noticed = true;
        let was = self.up.replace(up);
        if was == Some(up) || (was.is_none() && up) {
            return;
        }
        if up {
            self.event(at, "link_up", None);
            if let Some(from) = self.down_since.take()
                && self.downs.len() < DOWNS_LISTED
            {
                self.downs.push(DownSpan { from: self.iso(from), to: Some(self.iso(at)), ms: Some((at - from).max(0) as u64) });
            }
        } else {
            self.event(at, "link_down", None);
            self.downs_total += 1;
            self.down_since = Some(at);
        }
    }

    /// A change notice: about this adapter (by its index) or not. Its link is read afresh from
    /// Windows' adapter list (a local read: nothing is sent), since the notice's row says nothing
    /// sure about it. True when it should make a check.
    fn notice(&mut self, c: Change, at: i64) -> bool {
        let (Change::Interface { index } | Change::Address { index }) = c;
        let iface = matches!(c, Change::Interface { .. });
        if !iface && index == self.adapter.index {
            return true;
        }
        // Windows can give the adapter a new index (disabled and enabled again, a USB or dock NIC
        // plugged in again), so whose notice it is goes by the index the list has for its GUID now.
        let Ok(list) = self.svc.net.adapters() else {
            return index == self.adapter.index;
        };
        match list.iter().find(|a| a.guid == self.adapter.guid) {
            Some(a) => {
                self.adapter.index = a.index;
                if index != a.index {
                    return false;
                }
                if iface {
                    self.link_seen(a.up, at);
                }
            }
            None if index == self.adapter.index => self.link_seen(false, at),
            None => return false,
        }
        true
    }

    /// The change notices that came since the last look, each at the time now.
    fn drain(&mut self, rx: &Receiver<Change>) {
        let now = self.svc.now();
        while let Ok(c) = rx.try_recv() {
            if self.notice(c, now) {
                self.pending = Some((self.pending.map_or(now, |p| p.0), now));
            }
        }
    }

    /// One check through `check_once` on a thread of its own, while this thread keeps reading the
    /// change notices and saving a background run's file every 5 s (a check can take 8 s).
    fn check_saving(&mut self, rx: &Receiver<Change>) -> Result<Run, Failure> {
        let (svc, look) = (self.svc, self.look.clone());
        self.link_noticed = false;
        std::thread::scope(|s| {
            let (tx, done) = std::sync::mpsc::channel();
            s.spawn(move || {
                let _ = tx.send(check_once(&look, svc));
            });
            loop {
                match done.recv_timeout(std::time::Duration::from_millis(POLL_MS)) {
                    Ok(r) => return r,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        self.drain(rx);
                        self.save_due();
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(Failure::new("internal", INTERNAL)),
                }
            }
        })
    }

    /// One check, recorded: its verdict, what moved since the last one, the link as it saw it.
    fn check_now(&mut self, trigger: &'static str, rx: &Receiver<Change>) {
        let r = self.check_saving(rx);
        let at = self.svc.now();
        self.last_ms = at;
        let row = match &r {
            Ok(run) => {
                // The layer the verdict names: the first broken one (verdict.rs's rule).
                let layer = (run.verdict.state == State::Fail).then(|| run.layers.iter().find(|l| l.state == State::Fail).map(|l| layer_word(l.id))).flatten();
                CheckRow { at: self.iso(run.checked_ms), trigger, state: verdict_word(run.verdict.state), layer, text: said(&run.verdict.text) }
            }
            Err(f) if matches!(f.state, Some("no_such_adapter" | "no_adapter")) => CheckRow { at: self.iso(at), trigger, state: "fail", layer: Some("link"), text: "The adapter is gone: unplugged or disabled.".into() },
            Err(_) => CheckRow { at: self.iso(at), trigger, state: "unknown", layer: None, text: "Windows did not list the network adapters.".into() },
        };
        self.checks_total += 1;
        if row.state == "fail" {
            self.faults_total += 1;
            self.first_fault.get_or_insert_with(|| row.clone());
        }
        if self.checks.len() < CHECKS_LISTED {
            self.checks.push(row.clone());
        }
        self.last = Some(row);
        match r {
            Ok(run) => self.compare(&run),
            Err(f) if matches!(f.state, Some("no_such_adapter" | "no_adapter")) => {
                if self.snap.take().is_some() {
                    self.event(at, "gone", None);
                }
                if !self.link_noticed {
                    self.link_seen(false, at);
                }
            }
            Err(_) => {}
        }
    }

    /// What moved since the last check: events (the link, the address, the lease, the access
    /// point) and changes (a row whose state or finding moved).
    fn compare(&mut self, run: &Run) {
        let at = run.checked_ms;
        let now = Snap::of(run);
        // An unavailable reading neither starts a drop nor ends one in progress.
        if !self.link_noticed && let Some(up) = now.up {
            self.link_seen(up, at);
        }
        if let Some(old) = self.snap.take() {
            if now.ipv4 != old.ipv4 {
                let d = format!("{} → {}", old.ipv4.as_deref().unwrap_or("none"), now.ipv4.as_deref().unwrap_or("none"));
                self.event(at, "address", Some(d));
            } else if now.lease != old.lease && now.lease.is_some() {
                let d = now.lease.and_then(|t| self.svc.iso(t.saturating_mul(1000))).map(|t| format!("obtained {t}"));
                self.event(at, "lease", d);
            }
            if let (Some(a), Some(b)) = (old.bssid, now.bssid)
                && a != b
            {
                let d = format!("{} → {}", self.keys.key(&a).unwrap_or_default(), self.keys.key(&b).unwrap_or_default());
                self.event(at, "roam", Some(d));
            }
            for ((id, state, line), shape) in now.rows.iter().zip(&now.shapes) {
                let at_old = old.rows.iter().position(|r| r.0 == *id);
                let before = at_old.map(|i| &old.rows[i]);
                if at_old.is_some_and(|i| old.rows[i].1 == *state && old.shapes.get(i) == Some(shape)) {
                    continue;
                }
                self.changes_total += 1;
                if self.changes.len() < CHANGES_LISTED {
                    let from = before.map_or("unknown", |(_, s, _)| state_word(*s));
                    let (from, to) = if *id == LayerId::Switch { ("needs_admin", "needs_admin") } else { (from, state_word(*state)) };
                    self.changes.push(ChangeRow { at: self.iso(at), layer: layer_word(*id), from_state: from, to_state: to, line: line.clone() });
                }
            }
        } else if let Some(b) = now.bssid {
            self.keys.key(&b);
        }
        self.snap = Some(now);
    }

    /// Wait a moment (a background watch saves its file meanwhile). True when asked to stop.
    fn wait(&mut self, ms: u64) -> bool {
        if let Some(l) = self.live {
            if cli_runs::pending(&l.cfg, &l.id, "stop") {
                return true;
            }
            self.save_due();
        }
        (self.svc.pause)(ms);
        false
    }

    /// A background watch's file saved again, 5 s after the last time.
    fn save_due(&mut self) {
        let now = self.svc.now();
        if self.saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
            self.save(RunState::Running, None);
        }
    }

    /// The watch's window: a check at its start, then one every `--every` (counted again from a
    /// check a change made) and one after each burst of changes of this adapter, the change notices
    /// read every 250 ms. The state it ended in.
    fn go(&mut self) -> RunState {
        let now = self.svc.now();
        (self.from_ms, self.to_ms) = (now, now + self.a.for_ms as i64);
        let (tx, rx) = std::sync::mpsc::channel::<Change>();
        let (_notices, took) = (self.svc.notices)(Box::new(move |c| {
            let _ = tx.send(c);
        }));
        self.notices = took;
        let every = self.a.every_ms as i64;
        let mut began = self.svc.now();
        self.check_now("start", &rx);
        let mut next = began + every;
        // A burst of changes is checked 2 s after its last one, or 10 s after its first while it
        // goes on (a link that flaps all the time), and never sooner than 10 s after the last check
        // began.
        loop {
            self.drain(&rx);
            let now = self.svc.now();
            if now >= self.to_ms {
                self.end_ms = Some(self.to_ms);
                return RunState::Done;
            }
            let due = self.pending.map(|(first, last)| (last + DEBOUNCE_MS as i64).min(first + CHANGE_GAP_MS as i64).max(began + CHANGE_GAP_MS as i64));
            if due.is_some_and(|d| now >= d) {
                self.pending = None;
                if now - self.hour.0 >= 3_600_000 {
                    self.hour = (now, 0);
                }
                if self.hour.1 >= CHANGE_CHECKS_PER_HOUR {
                    // Past the hourly cap: the changes stay recorded (events), no check is made.
                    self.skipped += 1;
                    continue;
                }
                self.hour.1 += 1;
                began = now;
                self.check_now("change", &rx);
                next = now + every;
                continue;
            }
            if now >= next {
                began = now;
                self.check_now("every", &rx);
                next += every;
                if next <= self.svc.now() {
                    next = self.svc.now() + every;
                }
                continue;
            }
            let until = [Some(next), due, Some(self.to_ms)].into_iter().flatten().min().unwrap_or(now) - now;
            if self.wait((until.max(1) as u64).min(POLL_MS)) {
                self.end_ms = Some(self.svc.now());
                return RunState::Stopped;
            }
        }
    }

    fn report(&self, state: Option<RunState>) -> Report {
        // A finished window ends where it ended (planned, or the stop seen); one going on, now.
        let end = self.end_ms.unwrap_or_else(|| self.svc.now()).max(self.from_ms);
        let mut downs = self.downs.clone();
        if let Some(from) = self.down_since
            && downs.len() < DOWNS_LISTED
        {
            downs.push(DownSpan { from: self.iso(from), to: None, ms: None });
        }
        let run = state.and(self.live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(own_pid()), pid_started: cli_runs::own_start(), from: self.iso(self.from_ms), to: self.iso(self.to_ms) });
        let a = &self.adapter;
        Report {
            state,
            run,
            // Cleaned and cut here as the rebuild checks them (the engine already writes them so).
            adapter: AdapterRow { index: a.index, name: crate::text::clean(&a.name), description: crate::text::clean(&a.desc), medium: medium_word(a.medium) },
            from: self.iso(self.from_ms),
            to: self.iso(end),
            planned_to: self.iso(self.to_ms),
            every_ms: self.a.every_ms,
            notices: self.notices,
            checks: self.checks.clone(),
            checks_total: self.checks_total,
            faults_total: self.faults_total,
            first_fault: self.first_fault.clone(),
            checks_skipped: self.skipped,
            last: self.last.clone(),
            downs,
            downs_total: self.downs_total,
            down_since: self.down_since.map(|t| self.iso(t)),
            events: self.events.clone(),
            events_total: self.events_total,
            changes: self.changes.clone(),
            changes_total: self.changes_total,
            private: self.look.private,
            unfinished: false,
        }
    }

    /// A background watch's file, rewritten whole (beside it, then moved over it).
    fn save(&mut self, state: RunState, error: Option<&Failure>) {
        let Some(l) = self.live else { return };
        let result = self.report(Some(state)).json();
        let doc = run_document(&result, error);
        // What a panic marks failed from now on (the whole result, as saved).
        *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        let _ = cli_runs::save(&l.file, doc.as_bytes());
        self.saved_at = Some(self.svc.now());
    }
}

/// This process's id (GetCurrentProcessId): the run file names its copy by it.
fn own_pid() -> u32 {
    // SAFETY: no arguments, no failure.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() }
}

fn watch_now(a: &WatchArgs, svc: &Services) -> Outcome<J> {
    let mut w = match begin(a, svc, None) {
        Ok(w) => w,
        Err(f) => return Outcome::fail(f),
    };
    let state = w.go();
    Outcome::ok(w.report(Some(state)).json_plain())
}

// ---------- start, the background watch, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let now = svc.now();
    let off = (svc.offset)(now.div_euclid(1000)).unwrap_or(0);
    let local = now.div_euclid(1000) + i64::from(off) * 60;
    let (y, m, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// The report of a watch that has not begun (a prepared run file).
fn waiting_report(a: &WatchArgs, run: RunMeta) -> Report {
    Report {
        state: Some(RunState::Waiting),
        from: run.from.clone(),
        // Nothing has run yet: the window has no length so far.
        to: run.from.clone(),
        planned_to: run.to.clone(),
        checks_skipped: 0,
        unfinished: false,
        run: Some(run),
        adapter: AdapterRow { medium: "other", ..AdapterRow::default() },
        every_ms: a.every_ms,
        notices: false,
        checks: Vec::new(),
        checks_total: 0,
        faults_total: 0,
        first_fault: None,
        last: None,
        downs: Vec::new(),
        downs_total: 0,
        down_since: None,
        events: Vec::new(),
        events_total: 0,
        changes: Vec::new(),
        changes_total: 0,
        private: a.look.private,
    }
}

/// `start watch [watch's arguments]`: the watch detached. The background copy's line is
/// `_detached <id> <file>` and the watch's own line as the table writes it
/// (`cli_core::command_line`).
fn start_watch(a: &WatchArgs, copy: Vec<OsString>, call: &Call, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let now = svc.now();
    let (from, to) = (svc.iso(now).unwrap_or_default(), svc.iso(now + a.for_ms as i64).unwrap_or_default());
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        run_document(&waiting_report(a, meta).json(), None).into_bytes()
    };
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    // The adapter must be there: asked here as the copy asks it (`begin`), so an adapter that is
    // not there is refused before anything is made or started.
    begin(a, svc, None)?;
    // The folders this start may make, outermost first, and which of them are there already: a
    // refused start takes away again the ones it made (while empty), so it leaves nothing.
    let mut made: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &svc.portable {
        made.push(dir.join(crate::portable::DATA));
    }
    made.extend([svc.paths.local_data.clone(), svc.runs()]);
    made.retain(|d| std::fs::symlink_metadata(d).is_err());
    // A fresh portable copy has no `VibeLink-data` yet, and the run machinery makes only the
    // folders from the local data folder down: the one above is made here (a stick that cannot be
    // written fails in the machinery, with its own answer). A link at that name is refused: the
    // machinery would go through it, and so is one at its config or local.
    if let Some(dir) = &svc.portable {
        let _ = crate::portable::make_data_root(dir);
        if let Some(link) = crate::portable::data_link(dir) {
            return Err(link_refusal(&link));
        }
    }
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args }).inspect_err(|_| {
        for d in made.iter().rev() {
            let _ = std::fs::remove_dir(d);
        }
    })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    let summary = format!("A background watch checks the adapter every {} and after its changes until {}.", words_for(a.every_ms), hh_mm(&to));
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> watch <watch's line>`. Its document goes to its run
/// file; stdout is nobody's. Its own check first (the adapter must be there), then it takes over
/// only the file `start` prepared, holding its lock and a slot (`cli_runs::take_over`).
fn detached(id: String, file: PathBuf, a: &WatchArgs, svc: &Services) -> Outcome<J> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = check(file.as_os_str(), "run file", svc).map(|k| k.shown()).unwrap_or_else(|_| file.clone());
    let live = Live { id: id.clone(), file: file.clone(), shown: shown.clone(), cfg: cfg.clone() };
    let mut w = match begin(a, svc, Some(&live)) {
        Ok(w) => w,
        Err(f) => {
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    let c = cli_runs::Child { id: id.clone(), file: file.clone(), command: "watch".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &c, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    // Before its first save, the result a panic would mark: a whole one, with no check yet.
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some(w.report(Some(RunState::Running)).json());
    #[cfg(feature = "dev-hooks")]
    if dev("detached") {
        panic!("a panic on purpose (VIBELINK_DEV_PANIC)");
    }
    w.save(RunState::Running, None);
    let state = w.go();
    w.save(state, None);
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome::ok(w.report(Some(state)).json());
    drop(w);
    drop(taken);
    outcome
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// Text from a run file as VibeLink writes it (`text::clean_max(.., cap)`: no invisible
/// character, white space one space, trimmed, at most `cap` characters); None for anything else.
fn clean_of(v: &V, cap: usize) -> Option<String> {
    let s = v.as_str()?;
    (crate::text::clean_max(s, cap) == s).then(|| s.to_string())
}

/// A time from a run file: one this app writes (`Services::iso`), or "" (what it writes for a
/// moment Windows cannot convert).
fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.is_empty() || iso_unix_ms(s).is_some()).then(|| s.to_string())
}

fn opt_time(v: &V) -> Option<Option<String>> {
    match v {
        V::Null => Some(None),
        x => time_of(x).map(Some),
    }
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

/// A word of a fixed list, as the static word.
fn one_of(v: &V, list: &[&'static str]) -> Option<&'static str> {
    let s = v.as_str()?;
    list.iter().copied().find(|w| *w == s)
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

fn opt_u32(v: &V, k: &str) -> Option<Option<u32>> {
    match v.get(k)? {
        V::Null => Some(None),
        x => x.as_u64().and_then(|n| u32::try_from(n).ok()).map(Some),
    }
}

impl CheckRow {
    fn from_value(v: &V) -> Option<CheckRow> {
        let layer = match v.get("layer")? {
            V::Null => None,
            x => Some(one_of(x, LAYER_IDS)?),
        };
        Some(CheckRow { at: time_of(v.get("at")?)?, trigger: one_of(v.get("trigger")?, TRIGGERS)?, state: one_of(v.get("state")?, VERDICT_STATES)?, layer, text: clean_of(v.get("text")?, TEXT_CAP)? })
    }
}

impl Report {
    /// A run file's result, rebuilt from its typed fields (every one checked against what the
    /// writer writes); None when it is not a VibeLink watch's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        if doc.get("app")?.as_str()? != "vibelink" || doc.get("command")?.as_str()? != "watch" {
            return None;
        }
        let r = doc.get("result")?;
        let state = cfg.state(r.get("state")?.as_str()?)?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: opt_u32(m, "pid")?,
            pid_started: match m.get("pid_started")? {
                V::Null => None,
                x => Some(x.as_i64()?),
            },
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        // withheld says whether the values are whole: exactly one of the two lists it writes.
        let private = match r.get("withheld")?.as_array()?.iter().map(V::as_str).collect::<Option<Vec<_>>>()?.as_slice() {
            [] => true,
            ["mac", "bssid", "ipv6", "guid"] => false,
            _ => return None,
        };
        let a = r.get("adapter")?;
        // A prepared run (no adapter looked at yet) writes empty names.
        let name = |k: &str| a.get(k).and_then(|v| clean_of(v, NAME_CAP));
        let adapter = AdapterRow { index: u32::try_from(u(a, "index")?).ok()?, name: name("name")?, description: name("description")?, medium: one_of(a.get("medium")?, MEDIUMS)? };
        let w = r.get("window")?;
        let every_ms = u(w, "every_ms").filter(|n| (EVERY_MIN_MS..=EVERY_MAX_MS).contains(n))?;
        let checks = arr(r, "checks", CHECKS_LISTED)?.iter().map(CheckRow::from_value).collect::<Option<Vec<_>>>()?;
        let last = match r.get("last")? {
            V::Null => None,
            x => Some(CheckRow::from_value(x)?),
        };
        let failed = |c: &&CheckRow| c.state == "fail";
        let (faults_total, first_fault) = match (r.get("faults_total"), r.get("first_fault")) {
            // A run file from before these two (0.2.5): its listed checks tell them.
            (None, None) => (checks.iter().filter(failed).count() as u64, checks.iter().find(failed).cloned()),
            (Some(n), Some(V::Null)) if n.as_u64() == Some(0) => (0, None),
            (Some(n), Some(f)) => (n.as_u64().filter(|n| *n > 0)?, Some(CheckRow::from_value(f).filter(|c| failed(&c))?)),
            _ => return None,
        };
        let l = r.get("link")?;
        let downs = arr(l, "downs", DOWNS_LISTED)?
            .iter()
            .map(|x| {
                let ms = match x.get("duration_ms")? {
                    V::Null => None,
                    d => Some(d.as_u64()?),
                };
                Some(DownSpan { from: time_of(x.get("from")?)?, to: opt_time(x.get("to")?)?, ms })
            })
            .collect::<Option<Vec<_>>>()?;
        let events = arr(r, "events", EVENTS_LISTED)?
            .iter()
            .map(|x| {
                let detail = match x.get("detail")? {
                    V::Null => None,
                    d => Some(clean_of(d, DETAIL_CAP)?),
                };
                Some(EventRow { at: time_of(x.get("at")?)?, kind: one_of(x.get("kind")?, EVENT_KINDS)?, detail })
            })
            .collect::<Option<Vec<_>>>()?;
        let changes = arr(r, "changes", CHANGES_LISTED)?
            .iter()
            .map(|x| Some(ChangeRow { at: time_of(x.get("at")?)?, layer: one_of(x.get("layer")?, LAYER_IDS)?, from_state: one_of(x.get("from_state")?, LAYER_STATES)?, to_state: one_of(x.get("to_state")?, LAYER_STATES)?, line: clean_of(x.get("line")?, TEXT_CAP)? }))
            .collect::<Option<Vec<_>>>()?;
        Some(Report {
            state: Some(state),
            run: Some(run),
            adapter,
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            planned_to: time_of(w.get("planned_to")?)?,
            checks_skipped: u(r, "checks_skipped")?,
            // A settled run's error says its process ended before it finished.
            unfinished: doc.get("error").and_then(|e| e.get("state")).and_then(V::as_str) == Some("ended_unfinished"),
            every_ms,
            notices: r.get("notices")?.as_bool()?,
            checks_total: u(r, "checks_total")?.max(checks.len() as u64),
            checks,
            faults_total,
            first_fault,
            last,
            downs_total: u(l, "downs_total")?.max(downs.len() as u64),
            downs,
            down_since: opt_time(l.get("down_since")?)?,
            events_total: u(r, "events_total")?.max(events.len() as u64),
            events,
            changes_total: u(r, "changes_total")?.max(changes.len() as u64),
            changes,
            private,
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibeLink declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "partial" => "The watch ended with part of its work not done.",
        "internal" => "The watch failed.",
        _ => "The watch did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibeLink run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = Report::from_value(&rf.doc, cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        r.state = Some(RunState::Failed);
        r.unfinished = true;
        let f = Failure::new("io", "The watch's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, run_document(&r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = Report::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run.as_mut() {
        m.file = file.clone();
    }
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

/// The runs, newest first. A runs folder the machinery refuses (a link at it or at the data
/// folder, a share, ...) is that refusal, never "no runs"; one simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let r = Report::from_value(&run.doc, &cfg).filter(|r| r.run.as_ref().is_some_and(|m| m.id == id))?;
        going += usize::from(run.going && !stale);
        Some(obj! { "id" => id, "file" => core::lossy_os(shown_place(file, svc).as_os_str()).0, "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "checks" => r.checks_total, "summary" => r.summary() })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    // Files that are no VibeLink run are not runs (the machinery counts every id-named file).
    let total = listing.total.saturating_sub(listing.skipped);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, listing.rows.len(), listing.cut) {
        (0, _, false) => "There are no runs.".to_string(),
        (0, _, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (t, n, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on."),
        (t, n, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on."),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(total)), ("cut", J::from(listing.cut)), ("more", J::from(listing.more)), ("skipped", J::from(listing.skipped))])
}
