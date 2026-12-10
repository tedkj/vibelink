//! VibeLink: what this network jack is: switch, port, VLAN and what works. A VibeWare app: Rust and Slint on the software renderer,
//! one small exe, no runtime beside it.
//!
//! `controller` ties the app to the window, which only lays out and draws.

pub mod adapter;
pub mod capture;
pub mod cdp;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod controller;
pub mod dns;
pub mod fake;
pub mod frame;
pub mod gateway;
pub mod helper;
pub mod host;
pub mod http;
pub mod ip;
pub mod launch;
pub mod layers;
pub mod lldp;
pub mod net;
pub mod oui;
pub mod pktmon;
pub mod portable;
pub mod prefs;
pub mod report;
pub mod sntp;
pub mod switch;
pub mod text;
pub mod trust;
pub mod verdict;
pub mod watch;
pub mod wifi;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibelink).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The adapter last picked (its GUID, "{...}").
    pub adapter: Option<String>,
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        // Bytes, not a &str slice: a multi-byte character can never split a slice here.
        let guid = |g: &str| {
            let b = g.as_bytes();
            b.len() == 38 && b[0] == b'{' && b[37] == b'}' && b[1..37].iter().all(|c| c.is_ascii_hexdigit() || *c == b'-')
        };
        if !self.adapter.as_deref().is_none_or(guid) {
            self.adapter = None;
        }
        self
    }
}

/// The window with its basics wired: theme, version, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load().sanitized();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
