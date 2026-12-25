//! The window's brain. It lives on the UI thread: it keeps the prefs (in memory, saved on the
//! prefs thread), the toasts, the theme, the run of checks, the Listen and About's install check.
//! The .slint files lay out what it hands them; every word and choice is made here.
//!
//! A run: one worker reads the adapters and the chosen one's basics (link, Wi-Fi, addressing);
//! then the gateway, DNS, time and internet probes go out at once, each on its own worker.
//! Every answer carries its run's seq; an answer for an older run does nothing. A Listen has
//! its own epoch the same way.

use crate::adapter::{self, Adapter, Duplex, Medium};
use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::helper::{CapEvent, done};
use crate::layers::{self, Action, Basics, DnsRead, GwRead, Layer, LayerId, NetRead, State as LState, TimeRead};
use crate::net::Net;
use crate::prefs::{Change, Store};
use crate::switch::{self, Cap, Fin, Heard, Nic};
use crate::verdict::{self, Verdict};
use crate::{AppWindow, CheckDot, CheckRow, DetailInfo, DetailPair, LayerRow, Prefs, Theme, ToastItem, ToastKind, VerdictInfo};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the app opens outside itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opening {
    Portal(String),
    LocationSettings,
}

/// Save As: the name offered, the path picked (None: cancelled).
pub type SaveDialog = Box<dyn Fn(&str) -> Option<PathBuf>>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer (a toast's "Show").
    pub reveal: Box<dyn Fn(&Path)>,
    pub open: Box<dyn Fn(Opening) -> Result<(), String>>,
    /// Save As for the report: the path picked, or None.
    pub save_dialog: SaveDialog,
    pub net: Arc<dyn Net>,
    /// Unix seconds now, and local time text for Unix seconds ("2026-10-22 14:02:11").
    pub now: Box<dyn Fn() -> i64>,
    pub local: Arc<dyn Fn(i64) -> String + Send + Sync>,
    /// The window to put the UAC prompt over.
    pub hwnd: Box<dyn Fn() -> isize>,
    /// Tests: work runs on the UI thread, at once or held (`hold`) until `release`.
    pub manual: bool,
    pub hold: Cell<bool>,
    /// Watch Windows' network changes (the real app).
    pub watch: bool,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `relnet::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
    /// Installed, or a portable copy (and whether its folder can be written).
    pub place: crate::portable::Mode,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `relnet::fetch_release_list`, and is the only place that names it.
    pub fn system(place: crate::portable::Mode, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            // The shell call runs on its own thread (a shell call never on the window's);
            // a failure comes back as a toast.
            open: Box::new(|o| {
                std::thread::spawn(move || {
                    let r = match o {
                        Opening::Portal(u) => crate::host::open_portal(&u),
                        Opening::LocationSettings => crate::host::open_location_settings(),
                    };
                    if let Err(e) = r {
                        let _ = slint::invoke_from_event_loop(move || {
                            APP.with(|a| {
                                if let Some(app) = a.borrow().upgrade() {
                                    app.toast(&e, ToastKind::Error, None);
                                }
                            })
                        });
                    }
                });
                Ok(())
            }),
            save_dialog: Box::new(crate::host::save_dialog),
            net: Arc::new(crate::net::System),
            now: Box::new(crate::host::now_unix),
            local: Arc::new(crate::host::local_text),
            hwnd: Box::new(crate::host::active_window),
            manual: false,
            hold: Cell::new(false),
            watch: true,
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
            place,
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// What a portable copy still leaves on the PC: the chip's tip says it.
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists), and keeps a location permission you give it under this exe's path.";

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

/// One change to the prefs, applied by the prefs thread onto the newest saved ones.
type PrefsChange = Change<Prefs>;

/// After a change, when the window looks whether the prefs thread met a garbled file.
const PREFS_TELL_MS: u64 = 500;
/// Network changes come in bursts: one run 2 s after the last.
pub(crate) const DEBOUNCE_MS: u64 = 2_000;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, in order, so the last value of each setting wins). Reading
/// prefs.json is the disk too: never on the window's thread. Once the store is stopped
/// (`finish_prefs_of` gave up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. When either wait gives up, the store is stopped
/// (`Store::stop`): after this returns, the only write that can still land is one already inside
/// `write_atomic` at that moment (whole or not at all; the folder made if missing, so a caller
/// that removes the folder waits for it first with `Store::settle`). Every later flush writes
/// nothing; the changes not written are lost, unsaid, as they would be when the process ends.
fn finish_prefs_of(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

/// What a worker brings back.
pub enum Msg {
    Basics { seq: u64, adapters: Result<Vec<Adapter>, String>, chosen: Option<usize>, basics: Option<Box<Basics>> },
    Gateway { seq: u64, read: GwRead },
    Dns { seq: u64, read: DnsRead },
    Time { seq: u64, read: TimeRead },
    Internet { seq: u64, read: NetRead },
    Cap { epoch: u64, ev: CapEvent },
    Saved(Result<PathBuf, String>),
}

/// The run's reads so far.
#[derive(Default)]
struct Run {
    seq: u64,
    listed: bool,
    list_error: Option<String>,
    basics: Option<Basics>,
    gw: Option<GwRead>,
    dns: Option<DnsRead>,
    time: Option<TimeRead>,
    net: Option<NetRead>,
    /// When every layer had answered.
    checked: Option<i64>,
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    toast_time: HashMap<i32, (u64, u64)>,
    adapters: Vec<Adapter>,
    /// The adapter shown (its GUID).
    selected: Option<String>,
    /// The adapter the user picked (remembered in the prefs, or picked now): shown again as
    /// soon as it is back, after runs that went to another one while it was gone (not while a
    /// Listen runs on the one shown, or its result stands there).
    picked: Option<String>,
    /// The adapters were listed once this session (a saved pick absent then is let go).
    listed_once: bool,
    run: Run,
    /// The row the user picked (None: the first that needs attention).
    row: Option<LayerId>,
    /// The rows as last built.
    layers: Vec<Layer>,
    verdict: Option<Verdict>,
    // Listen.
    cap_epoch: u64,
    cap: Option<Cap>,
    heard: Vec<Heard>,
    cap_stop: Option<Arc<AtomicBool>>,
    /// The adapter the capture was for, and its MAC (its own frames are not the switch's).
    cap_guid: Option<String>,
    cap_mac: Option<[u8; 6]>,
    /// Seconds since the helper connected, and when it did (the report says it).
    cap_secs: u32,
    cap_at: Option<i64>,
    /// A run saw the cable out while the Listen ran, and nothing was heard since: what is in
    /// `heard` is not the next jack's.
    cap_unplugged: bool,
    net_gen: u64,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

impl State {
    /// The Listen and what it heard are gone: the row asks for a new one.
    fn forget_listen(&mut self) {
        if let Some(stop) = &self.cap_stop {
            stop.store(true, Ordering::SeqCst);
        }
        self.cap_epoch += 1;
        self.cap = None;
        self.heard.clear();
        self.cap_guid = None;
    }

    /// The Listen is over. What it heard before the cable was pulled goes if the cable is back in,
    /// maybe in another jack; with the cable still out (or a run under way) the next run decides.
    fn finish_listen(&mut self, fin: Fin) {
        self.cap = Some(Cap::Finished(fin));
        let up = self.run.basics.as_ref().is_some_and(|b| b.link.connected == Ok(Some(true)));
        if self.cap_unplugged && up && !self.heard.is_empty() {
            self.forget_listen();
        }
    }
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    st: RefCell<State>,
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    toasts: Rc<VecModel<ToastItem>>,
    rows: Rc<VecModel<LayerRow>>,
    pairs: Rc<VecModel<DetailPair>>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
    me: RefCell<std::rc::Weak<App>>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    held: RefCell<Vec<Box<dyn FnOnce() -> Msg>>>,
    countdown: Timer,
    #[cfg(windows)]
    watch: RefCell<Option<crate::watch::Watch>>,
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn state_int(s: LState) -> i32 {
    match s {
        LState::Checking => 0,
        LState::Ok => 1,
        LState::Info => 2,
        LState::Warn => 3,
        LState::Fail => 4,
        LState::Unknown => 5,
        LState::Skipped => 6,
    }
}

impl App {
    /// Wire the controller to a window made by `crate::window`, and start the first run.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let selected = prefs.adapter.clone();
        let picked = selected.clone();
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(State { prefs, selected, picked, ..State::default() }),
            prefs_tx,
            prefs_pending,
            toasts: Rc::new(VecModel::default()),
            rows: Rc::new(VecModel::default()),
            pairs: Rc::new(VecModel::default()),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
            me: RefCell::new(std::rc::Weak::new()),
            inbox: Arc::new(Mutex::new(Vec::new())),
            held: RefCell::new(Vec::new()),
            countdown: Timer::default(),
            #[cfg(windows)]
            watch: RefCell::new(None),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_detail_pairs(ModelRc::from(app.pairs.clone()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        // About's version line, the Portable chip and its tip.
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.place.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        ui.set_portable(app.svc.place.portable());
        let data = app.svc.place.dir().map(|d| crate::text::clean_max(&d.join(crate::portable::DATA).to_string_lossy(), 2048)).unwrap_or_default();
        ui.set_portable_tip(s(match &app.svc.place {
            crate::portable::Mode::Portable { .. } => format!("Settings are kept in {data}. {PORTABLE_TRACE}"),
            // A link is not used for writing, though the folder may well be writable: said so.
            crate::portable::Mode::ReadOnly { link: Some(link), .. } => {
                format!("{} is a link, so VibeLink writes nothing there: changes are kept until VibeLink closes. {PORTABLE_TRACE}", crate::text::clean_max(&link.to_string_lossy(), 2048))
            }
            crate::portable::Mode::ReadOnly { link: None, .. } => format!("{data} cannot be written: settings are kept until VibeLink closes. {PORTABLE_TRACE}"),
            crate::portable::Mode::Installed => String::new(),
        }));
        app.wire(ui);
        if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if app.svc.place.read_only() {
            app.toast("Portable, read-only: settings will not be kept.", ToastKind::Info, None);
        }
        #[cfg(windows)]
        if app.svc.watch {
            // Any change, whichever interface it names: the window looks again (debounced).
            *app.watch.borrow_mut() = Some(crate::watch::Watch::start(Box::new(|_| {
                let _ = slint::invoke_from_event_loop(|| {
                    APP.with(|a| {
                        if let Some(app) = a.borrow().upgrade() {
                            app.network_changed();
                        }
                    })
                });
            })));
        }
        app.refresh();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_adapter_picked, |a, i| a.adapter_picked(i));
        on!(on_run_again, |a| a.refresh());
        on!(on_listen_clicked, |a| a.listen_clicked());
        on!(on_copy_report, |a| a.copy_report());
        on!(on_save_report, |a| a.save_report());
        on!(on_row_clicked, |a, i| a.row_clicked(i));
        on!(on_detail_action, |a| a.detail_action());
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    // ---------- prefs ----------

    pub fn prefs(&self) -> Prefs {
        self.st.borrow().prefs.clone()
    }

    pub fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here); the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
    }

    /// At exit (and in tests): end a Listen (the helper sees its pipe close and ends), then the
    /// prefs writer's last changes onto the file, two seconds at most for each wait; when one
    /// gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        if let Some(stop) = &self.st.borrow().cap_stop {
            stop.store(true, Ordering::SeqCst);
        }
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        // An installed copy has its uninstaller and command line checked too; a portable one, its
        // exe alone.
        let installed = !self.svc.place.portable();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- workers ----------

    /// Run `work` off the UI thread; its message comes back to `handle` (tests: at once, or
    /// held until `release`).
    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual {
            if self.svc.hold.get() {
                self.held.borrow_mut().push(Box::new(work));
            } else {
                let m = work();
                self.handle(m);
            }
            return;
        }
        let inbox = self.inbox.clone();
        let _ = std::thread::Builder::new().name("worker".into()).stack_size(512 * 1024).spawn(move || {
            let m = work();
            inbox.lock().unwrap_or_else(|e| e.into_inner()).push(m);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
    }

    /// Tests: the jobs held back so far.
    pub fn held(&self) -> usize {
        self.held.borrow().len()
    }

    /// Tests: let the held jobs answer, in the order they were started (the answers may start
    /// more jobs: those are held too while `hold` is on).
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    fn drain(&self) {
        let msgs = std::mem::take(&mut *self.inbox.lock().unwrap_or_else(|e| e.into_inner()));
        for m in msgs {
            self.handle(m);
        }
    }

    /// Tests and the network watcher: one message, as if a worker had brought it.
    pub fn handle(&self, m: Msg) {
        match m {
            Msg::Basics { seq, adapters, chosen, basics } => self.basics_read(seq, adapters, chosen, basics.map(|b| *b)),
            Msg::Gateway { seq, read } => self.probe_read(seq, |r| r.gw = Some(read)),
            Msg::Dns { seq, read } => self.probe_read(seq, |r| r.dns = Some(read)),
            Msg::Time { seq, read } => self.probe_read(seq, |r| r.time = Some(read)),
            Msg::Internet { seq, read } => self.probe_read(seq, |r| r.net = Some(read)),
            Msg::Cap { epoch, ev } => self.capture_event(epoch, ev),
            Msg::Saved(r) => match r {
                Ok(p) => {
                    let file = p.file_name().map(|f| crate::text::clean(&f.to_string_lossy())).unwrap_or_default();
                    self.toast(&format!("Saved {file}"), ToastKind::Ok, Some(p));
                }
                Err(e) => self.toast(&e, ToastKind::Error, None),
            },
        }
        self.rebuild();
    }

    // ---------- the run ----------

    /// A new run of every layer on the shown adapter (or the default one).
    pub fn refresh(&self) {
        let (seq, keep, picked, shown) = {
            let mut st = self.st.borrow_mut();
            st.run = Run { seq: st.run.seq + 1, ..Run::default() };
            // A running Listen, and what one heard, keep their adapter shown while it is there: only
            // its adapter leaving, or another one picked, ends them.
            let keep = matches!(st.cap, Some(Cap::Asking) | Some(Cap::Listening { .. })) || !st.heard.is_empty();
            (st.run.seq, keep, st.picked.clone(), st.selected.clone())
        };
        let net = self.svc.net.clone();
        self.rebuild();
        self.bg(move || {
            let adapters = net.adapters().map(adapter::offerable);
            let (chosen, basics) = match &adapters {
                Ok(list) => {
                    // The user's pick while it is listed; else the one shown stays while it is
                    // there, and only when it is gone does the default route choose.
                    let there = |g: &String| list.iter().any(|a| a.guid.eq_ignore_ascii_case(g));
                    let keep = keep && shown.as_ref().is_some_and(there);
                    let remembered = picked.filter(|g| !keep && there(g)).or(shown);
                    let i = adapter::default_adapter(list, remembered.as_deref(), net.best_interface());
                    (i, i.map(|i| Box::new(net.basics(&list[i], list))))
                }
                Err(_) => (None, None),
            };
            Msg::Basics { seq, adapters, chosen, basics }
        });
    }

    /// Windows says the network changed: one run, 2 s after the last change.
    pub fn network_changed(&self) {
        let generation = {
            let mut st = self.st.borrow_mut();
            st.net_gen += 1;
            st.net_gen
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(DEBOUNCE_MS), move || {
            if let Some(a) = w.upgrade()
                && a.st.borrow().net_gen == generation
            {
                a.refresh();
            }
        });
    }

    fn basics_read(&self, seq: u64, adapters: Result<Vec<Adapter>, String>, chosen: Option<usize>, basics: Option<Basics>) {
        if seq != self.st.borrow().run.seq {
            return; // an older run's
        }
        let probe = {
            let mut st = self.st.borrow_mut();
            st.run.listed = true;
            // A listing error says nothing about which adapters are there: the one shown, and a
            // Listen on it, stay.
            let listed = adapters.is_ok();
            match adapters {
                Ok(list) => {
                    st.adapters = list;
                    st.run.list_error = None;
                    // A saved pick that is not plugged in at the session's first listing is not
                    // this session's: when it comes back the window stays on the one it shows
                    // (the prefs keep it for the next start).
                    if !st.listed_once {
                        st.listed_once = true;
                        if st.picked.as_ref().is_some_and(|g| !st.adapters.iter().any(|a| a.guid.eq_ignore_ascii_case(g))) {
                            st.picked = None;
                        }
                    }
                }
                Err(e) => {
                    st.run.list_error = Some(e);
                    st.adapters.clear();
                }
            }
            let guid = chosen.and_then(|i| st.adapters.get(i)).map(|a| a.guid.clone());
            if listed && guid != st.selected {
                // Another adapter than before (the remembered one is gone): its own rows.
                if st.selected.is_some() && guid.is_some() {
                    st.row = None;
                }
                st.selected = guid;
            }
            // A Listen for another adapter ends. A finished one ends with its link: the cable may
            // go into another jack next, and what was heard is this jack's. Pulled while the Listen
            // still ran, it ends at the first run after it that knows the link, up or down.
            let link = basics.as_ref().and_then(|b| b.link.connected.clone().ok().flatten());
            let unplugged = matches!(st.cap, Some(Cap::Finished(_))) && (link == Some(false) || (link == Some(true) && st.cap_unplugged));
            if link == Some(false) && matches!(st.cap, Some(Cap::Asking) | Some(Cap::Listening { .. })) {
                st.cap_unplugged = true;
            }
            if listed && st.cap_guid.is_some() && (st.cap_guid != st.selected || unplugged) {
                st.forget_listen();
            }
            st.run.basics = basics;
            st.run.basics.clone().filter(|b| b.link_up() && !b.gone())
        };
        let Some(b) = probe else {
            self.check_done();
            return;
        };
        let net = self.svc.net.clone();
        let bb = b.clone();
        self.bg(move || Msg::Gateway { seq, read: net.gateway(&bb) });
        let net = self.svc.net.clone();
        let bb = b.clone();
        self.bg(move || Msg::Dns { seq, read: net.dns(&bb) });
        let net = self.svc.net.clone();
        self.bg(move || Msg::Time { seq, read: net.time() });
        let net = self.svc.net.clone();
        let v6 = b.has_global6();
        self.bg(move || Msg::Internet { seq, read: net.internet(v6) });
    }

    fn probe_read(&self, seq: u64, put: impl FnOnce(&mut Run)) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.run.seq {
                return;
            }
            put(&mut st.run);
        }
        self.check_done();
    }

    /// Every layer answered: the run's time is now.
    fn check_done(&self) {
        let layers = self.layers();
        if !layers.is_empty() && layers.iter().all(|l| l.id == LayerId::Switch || l.state != LState::Checking) {
            let now = (self.svc.now)();
            let mut st = self.st.borrow_mut();
            st.run.checked.get_or_insert(now);
        }
    }

    /// The rows from what the run and the Listen have so far.
    fn layers(&self) -> Vec<Layer> {
        let st = self.st.borrow();
        let now = (self.svc.now)();
        let local = self.svc.local.clone();
        let clock = move |t: i64| local(t);
        let Some(b) = &st.run.basics else {
            // Not read yet: the rows of the adapter shown before, checking.
            if !st.run.listed {
                let medium = st.selected.as_ref().and_then(|g| st.adapters.iter().find(|a| &a.guid == g)).map_or(Medium::Ethernet, |a| a.medium);
                return layers::order(medium).into_iter().map(|id| if id == LayerId::Switch { self.switch_layer(None) } else { Layer::checking(id) }).collect();
            }
            return Vec::new();
        };
        // The rows as the command line builds them too (`layers::rows`), everything shown whole.
        let probes = layers::Probes { gw: st.run.gw.as_ref(), dns: st.run.dns.as_ref(), time: st.run.time.as_ref(), net: st.run.net.as_ref() };
        layers::rows(b, probes, &|| self.switch_layer(Some(b)), now, &clock, layers::Show::WINDOW)
    }

    fn switch_layer(&self, b: Option<&Basics>) -> Layer {
        let st = self.st.borrow();
        let cap = st.cap.clone().unwrap_or(Cap::Idle);
        let nic = b.map(|b| Nic {
            full_duplex: match &b.link.duplex {
                Ok(Duplex::Full) => Some(true),
                Ok(Duplex::Half) => Some(false),
                _ => None,
            },
            speed: b.link.rx_bps,
            vlan: b.nic_vlan,
        });
        let wired = b.is_none_or(|b| b.adapter.medium == Medium::Ethernet);
        let up = b.is_none_or(|b| b.link_up());
        switch::eval_switch(&cap, &st.heard, &nic.unwrap_or_default(), wired, up)
    }

    // ---------- the window ----------

    /// Put the state into the window: rows, verdict, detail, bar, status.
    fn rebuild(&self) {
        let Some(ui) = self.ui() else { return };
        let layers = self.layers();
        let ipv6_works = layers::ipv6_works(self.st.borrow().run.net.as_ref());
        let list_error = self.st.borrow().run.list_error.clone();
        let listed = self.st.borrow().run.listed;
        let v = if let Some(e) = &list_error {
            Verdict { state: LState::Unknown, text: e.clone(), notes: vec![] }
        } else if listed && self.st.borrow().adapters.is_empty() {
            Verdict { state: LState::Fail, text: "No network adapter: Windows lists no Ethernet or Wi-Fi card.".into(), notes: vec![] }
        } else {
            verdict::verdict(&layers, ipv6_works)
        };
        // The row shown: the user's pick, else the first that needs a look.
        let row = {
            let st = self.st.borrow();
            st.row.filter(|r| layers.iter().any(|l| l.id == *r)).or_else(|| {
                layers.iter().find(|l| matches!(l.state, LState::Fail | LState::Warn | LState::Unknown) && l.id != LayerId::Switch).or(layers.first()).map(|l| l.id)
            })
        };
        let rows: Vec<LayerRow> = layers
            .iter()
            .enumerate()
            .map(|(i, l)| LayerRow {
                id: i as i32,
                name: s(l.id.name().to_uppercase()),
                line: s(&l.line),
                value: s(&l.value),
                state: state_int(l.state),
                selected: Some(l.id) == row,
                a11y: s(format!("{}{}{}", crate::report::state_word(l.state), if l.line.is_empty() { String::new() } else { format!(": {}", l.line) }, if l.value.is_empty() { String::new() } else { format!(" ({})", l.value) })),
            })
            .collect();
        set_model(&self.rows, rows);
        if let Some(l) = layers.iter().find(|l| Some(l.id) == row) {
            ui.set_detail(DetailInfo {
                title: s(l.id.name()),
                state: state_int(l.state),
                state_word: s(crate::report::state_word(l.state)),
                line: s(&l.line),
                notes: ModelRc::new(VecModel::from(l.notes.iter().map(s).collect::<Vec<_>>())),
                action: s(match &l.action {
                    Some(Action::LocationSettings) => "Location settings",
                    Some(Action::OpenPortal(_)) => "Open portal",
                    None => "",
                }),
            });
            let mut pairs = Vec::new();
            for sec in &l.sections {
                pairs.push(DetailPair { key: s(&sec.title), value: s(""), mono: false, section: true });
                for p in &sec.pairs {
                    pairs.push(DetailPair { key: s(&p.key), value: s(&p.value), mono: p.mono, section: false });
                }
            }
            set_model(&self.pairs, pairs);
        } else {
            ui.set_detail(DetailInfo::default());
            set_model(&self.pairs, Vec::new());
        }
        ui.set_verdict(VerdictInfo { state: state_int(v.state), text: s(&v.text), notes: ModelRc::new(VecModel::from(v.notes.iter().map(s).collect::<Vec<_>>())) });
        // The bar.
        let st = self.st.borrow();
        let labels: Vec<SharedString> = st.adapters.iter().map(|a| s(a.label())).collect();
        let pick = st.selected.as_ref().and_then(|g| st.adapters.iter().position(|a| &a.guid == g)).map_or(-1, |i| i as i32);
        ui.set_adapters(ModelRc::new(VecModel::from(labels)));
        ui.set_pick(pick);
        let running = layers.iter().any(|l| l.id != LayerId::Switch && l.state == LState::Checking) || !st.run.listed;
        ui.set_running(running);
        let b = st.run.basics.as_ref();
        let wired = b.is_some_and(|b| b.adapter.medium == Medium::Ethernet);
        let up = b.is_some_and(|b| b.link_up());
        let listening = matches!(st.cap, Some(Cap::Asking) | Some(Cap::Listening { .. }));
        ui.set_listening(listening);
        ui.set_can_listen(wired && up && !listening);
        ui.set_listen_tip(s(if listening {
            "Stop listening (what arrived is kept)"
        } else if b.is_some() && !wired {
            "LLDP and CDP stay on the wire: Listen needs a wired adapter"
        } else if b.is_some() && !up {
            "Plug in the cable first"
        } else {
            "Ask the switch over LLDP and CDP, through Windows' Packet Monitor (one admin prompt)"
        }));
        ui.set_has_report(!layers.is_empty());
        // The status line.
        let (done, total) = verdict::answered(&layers, st.cap.as_ref().is_some_and(|c| !matches!(c, Cap::Idle)));
        let name = b.map(|b| crate::text::clean(&b.adapter.name)).unwrap_or_default();
        let when = match st.run.checked {
            Some(t) => format!("checked {}", (self.svc.local)(t).get(11..).unwrap_or("")),
            None => "checking".into(),
        };
        let status = if st.run.listed && st.adapters.is_empty() {
            "No adapter to check".to_string()
        } else if name.is_empty() {
            format!("{when} · {done} of {total} layers answered")
        } else {
            format!("{name} · {when} · {done} of {total} layers answered")
        };
        ui.set_status_left(s(if self.svc.place.portable() { format!("Portable · {status}") } else { status }));
        ui.set_rows_empty(s(if st.run.listed && st.adapters.is_empty() {
            if st.run.list_error.is_some() { "The adapters could not be read." } else { "No Ethernet or Wi-Fi card. Plug in a USB adapter or turn one on in Windows' settings." }
        } else {
            ""
        }));
        ui.set_status_right(s(match &st.cap {
            Some(Cap::Listening { left, stopping: false }) => format!("Listening {}:{:02}", left / 60, left % 60),
            Some(Cap::Asking) => "Waiting for the admin prompt".into(),
            _ => String::new(),
        }));
        drop(st);
        let mut st = self.st.borrow_mut();
        st.layers = layers;
        st.verdict = Some(v);
    }

    /// The rows as the window shows them now.
    pub fn shown(&self) -> Vec<Layer> {
        self.st.borrow().layers.clone()
    }

    pub fn verdict(&self) -> Verdict {
        self.st.borrow().verdict.clone().unwrap_or(Verdict { state: LState::Checking, text: verdict::CHECKING.into(), notes: vec![] })
    }

    fn adapter_picked(&self, i: i32) {
        let guid = {
            let st = self.st.borrow();
            match st.adapters.get(i.max(0) as usize) {
                Some(a) if i >= 0 => a.guid.clone(),
                _ => return,
            }
        };
        let (shown, picked) = {
            let st = self.st.borrow();
            (st.selected.as_deref() == Some(guid.as_str()), st.picked.as_deref() == Some(guid.as_str()))
        };
        if shown && picked {
            return;
        }
        {
            let mut st = self.st.borrow_mut();
            // Picking the adapter shown in place of a pick that is gone makes it the pick.
            st.picked = Some(guid.clone());
            if !shown {
                // The new label can appear in a report before the adapter list answers.
                if st.cap_guid.is_some() {
                    st.forget_listen();
                    self.countdown.stop();
                }
                st.selected = Some(guid.clone());
                st.row = None;
            }
        }
        self.save_prefs(move |p| p.adapter = Some(guid.clone()));
        if !shown {
            self.refresh();
        }
    }

    fn row_clicked(&self, i: i32) {
        let id = self.st.borrow().layers.get(i.max(0) as usize).filter(|_| i >= 0).map(|l| l.id);
        if let Some(id) = id {
            self.st.borrow_mut().row = Some(id);
            self.rebuild();
        }
    }

    /// Up/Down by `d` rows; Home/End to the first or last (`d` of -1000 or 1000). The row comes
    /// into view.
    fn move_row(&self, d: i32) -> bool {
        let n = self.rows.row_count();
        if n == 0 {
            return false;
        }
        let cur = (0..n).find(|&i| self.rows.row_data(i).is_some_and(|r| r.selected));
        let next = match cur {
            Some(c) => (c as i32 + d).clamp(0, n as i32 - 1) as usize,
            None => 0,
        };
        let id = self.st.borrow().layers.get(next).map(|l| l.id);
        if let Some(id) = id {
            self.st.borrow_mut().row = Some(id);
            self.rebuild();
            if let Some(ui) = self.ui() {
                ui.set_scroll_to(next as i32);
                ui.set_scroll_seq(ui.get_scroll_seq() + 1);
            }
        }
        true
    }

    fn key(&self, text: &str, ctrl: bool, _shift: bool) -> bool {
        use slint::platform::Key;
        let k = |key: Key| text == SharedString::from(key).as_str();
        if k(Key::F5) {
            self.refresh();
            return true;
        }
        if ctrl && text.eq_ignore_ascii_case("c") {
            return self.copy_report();
        }
        if k(Key::UpArrow) {
            return self.move_row(-1);
        }
        if k(Key::DownArrow) {
            return self.move_row(1);
        }
        if k(Key::Home) {
            return self.move_row(-1000);
        }
        if k(Key::End) {
            return self.move_row(1000);
        }
        false
    }

    fn detail_action(&self) {
        let n = self.rows.row_count();
        let shown = (0..n).find(|&i| self.rows.row_data(i).is_some_and(|r| r.selected));
        let action = shown.and_then(|i| self.st.borrow().layers.get(i).and_then(|l| l.action.clone()));
        let r = match action {
            Some(Action::LocationSettings) => (self.svc.open)(Opening::LocationSettings),
            Some(Action::OpenPortal(u)) => (self.svc.open)(Opening::Portal(u)),
            None => return,
        };
        if let Err(e) = r {
            self.toast(&e, ToastKind::Error, None);
        }
    }

    // ---------- the report ----------

    fn adapter_label(&self) -> String {
        let st = self.st.borrow();
        st.run.basics.as_ref().map(|b| b.adapter.label()).or_else(|| st.selected.as_ref().and_then(|g| st.adapters.iter().find(|a| &a.guid == g)).map(|a| a.label())).unwrap_or_else(|| "none".into())
    }

    /// The report as it reads now.
    pub fn report(&self) -> String {
        let st = self.st.borrow();
        let when = (self.svc.local)(st.run.checked.unwrap_or_else(|| (self.svc.now)()));
        let v = st.verdict.clone().unwrap_or(Verdict { state: LState::Checking, text: verdict::CHECKING.into(), notes: vec![] });
        let mut layers = st.layers.clone();
        // The time above is the last run's; the switch was asked at its own.
        if let (Some(Cap::Finished(_)), Some(at), false) = (&st.cap, st.cap_at, st.heard.is_empty())
            && let Some(l) = layers.iter_mut().find(|l| l.id == LayerId::Switch)
        {
            l.line.push_str(&format!(" · listened {}", (self.svc.local)(at)));
        }
        let heard = st.heard.clone();
        drop(st);
        crate::report::build(&self.adapter_label(), &when, &v, &layers, &heard, crate::VERSION)
    }

    fn copy_report(&self) -> bool {
        if self.st.borrow().layers.is_empty() {
            return false;
        }
        let ok = (self.svc.copy)(&self.report());
        if !ok {
            self.toast("Could not copy the report: the clipboard is busy.", ToastKind::Error, None);
        }
        ok
    }

    fn save_report(&self) {
        if self.st.borrow().layers.is_empty() {
            return;
        }
        let when = (self.svc.local)((self.svc.now)());
        let name = format!("VibeLink {}.txt", when.replace(':', "").get(..15).unwrap_or("report"));
        let Some(path) = (self.svc.save_dialog)(&name) else { return };
        let text = crate::host::clipboard_text(&self.report());
        self.bg(move || Msg::Saved(crate::prefs::write_atomic(&path, text.as_bytes()).map(|_| path.clone()).map_err(|e| format!("Could not save the report: {e}"))));
    }

    // ---------- Listen ----------

    /// The Listen's epoch now (tests answer for it).
    pub fn capture_epoch(&self) -> u64 {
        self.st.borrow().cap_epoch
    }

    /// The capture's stop flag (tests: whether it was asked to stop).
    pub fn capture_stopping(&self) -> bool {
        self.st.borrow().cap_stop.as_ref().is_some_and(|s| s.load(Ordering::SeqCst))
    }

    pub fn heard(&self) -> Vec<Heard> {
        self.st.borrow().heard.clone()
    }

    fn listen_clicked(&self) {
        let listening = matches!(self.st.borrow().cap, Some(Cap::Asking) | Some(Cap::Listening { .. }));
        if listening {
            return self.stop_listen();
        }
        let (epoch, stop, index) = {
            let mut st = self.st.borrow_mut();
            let Some(b) = st.run.basics.clone().filter(|b| b.adapter.medium == Medium::Ethernet && b.link_up()) else { return };
            st.cap_epoch += 1;
            let stop = Arc::new(AtomicBool::new(false));
            st.cap_stop = Some(stop.clone());
            st.cap = Some(Cap::Asking);
            st.heard.clear();
            st.cap_guid = Some(b.adapter.guid.clone());
            st.cap_mac = b.adapter.mac;
            st.cap_secs = 0;
            st.cap_unplugged = false;
            st.row = Some(LayerId::Switch);
            (st.cap_epoch, stop, b.adapter.index)
        };
        self.countdown.stop();
        let hwnd = (self.svc.hwnd)();
        let net = self.svc.net.clone();
        if self.svc.manual {
            net.listen(index, hwnd, stop, &|_| {});
        } else {
            let _ = std::thread::Builder::new().name("listen".into()).spawn(move || {
                net.listen(index, hwnd, stop, &|ev| {
                    let _ = slint::invoke_from_event_loop(move || {
                        APP.with(|a| {
                            if let Some(app) = a.borrow().upgrade() {
                                app.handle(Msg::Cap { epoch, ev });
                            }
                        })
                    });
                });
            });
        }
        // Nobody connects in two minutes (the prompt left open): give up.
        let w = self.me.borrow().clone();
        Timer::single_shot(crate::helper::CONNECT_WAIT, move || {
            if let Some(a) = w.upgrade() {
                let asking = { a.st.borrow().cap_epoch == epoch && matches!(a.st.borrow().cap, Some(Cap::Asking)) };
                if asking {
                    a.handle(Msg::Cap { epoch, ev: CapEvent::NeverConnected("no answer at the admin prompt within 2 minutes".into()) });
                }
            }
        });
        self.rebuild();
    }

    fn stop_listen(&self) {
        let mut st = self.st.borrow_mut();
        if let Some(stop) = &st.cap_stop {
            stop.store(true, Ordering::SeqCst);
        }
        match st.cap.clone() {
            // Still at the prompt: done now; whatever comes later is another epoch's.
            Some(Cap::Asking) => {
                st.cap_epoch += 1;
                st.cap = Some(Cap::Finished(Fin::NeverConnected("stopped before the helper started".into())));
            }
            Some(Cap::Listening { left, .. }) => {
                st.cap = Some(Cap::Listening { left, stopping: true });
                // The helper says Done within a moment; if it does not, the stop stands anyway.
                let epoch = st.cap_epoch;
                let secs = st.cap_secs;
                let w = self.me.borrow().clone();
                Timer::single_shot(Duration::from_secs(3), move || {
                    if let Some(a) = w.upgrade() {
                        let still = { a.st.borrow().cap_epoch == epoch && matches!(a.st.borrow().cap, Some(Cap::Listening { .. })) };
                        if still {
                            a.st.borrow_mut().finish_listen(Fin::Stopped(secs));
                            a.countdown.stop();
                            a.rebuild();
                        }
                    }
                });
            }
            _ => {}
        }
        drop(st);
        self.rebuild();
    }

    /// One thing the Listen learned, for its epoch (another epoch's does nothing).
    pub fn capture_event(&self, epoch: u64, ev: CapEvent) {
        let mut st = self.st.borrow_mut();
        if epoch != st.cap_epoch || st.cap.is_none() {
            return;
        }
        let stop_countdown = |a: &App| a.countdown.stop();
        match ev {
            CapEvent::Unavailable => st.cap = Some(Cap::Unavailable),
            CapEvent::Asking => st.cap = Some(Cap::Asking),
            CapEvent::Declined => st.cap = Some(Cap::Declined),
            CapEvent::Connected => {
                st.cap = Some(Cap::Listening { left: crate::helper::LISTEN.as_secs() as u32, stopping: false });
                st.cap_secs = 0;
                st.cap_at = Some((self.svc.now)());
                drop(st);
                let w = self.me.borrow().clone();
                self.countdown.start(TimerMode::Repeated, Duration::from_secs(1), move || {
                    if let Some(a) = w.upgrade() {
                        a.tick(epoch);
                    }
                });
                self.rebuild();
                return;
            }
            CapEvent::Started => {}
            CapEvent::Frame(raw) => {
                // No early stop: the first LLDP and CDP to arrive may be a host pretending
                // to be the switch, so the Listen runs its 65 s (one CDP interval and then some)
                // and every device that speaks in it is heard, unless the user presses Stop.
                let (own, secs) = (st.cap_mac, st.cap_secs);
                // The first one after the cable was out: what was heard before it may be another jack's.
                let mut fresh = Vec::new();
                if st.cap_unplugged && switch::take(&mut fresh, &raw, own, secs).is_some() {
                    st.heard = fresh;
                    st.cap_unplugged = false;
                } else {
                    switch::take(&mut st.heard, &raw, own, secs);
                }
            }
            CapEvent::Done(reason) => {
                let fin = match reason {
                    done::STOP => Fin::Stopped(st.cap_secs),
                    _ => Fin::Time,
                };
                st.finish_listen(fin);
                drop(st);
                stop_countdown(self);
                self.rebuild();
                return;
            }
            CapEvent::Failed(e) => {
                st.cap = Some(Cap::Failed(crate::text::clean(&e)));
                drop(st);
                stop_countdown(self);
                self.rebuild();
                return;
            }
            CapEvent::Gone => {
                st.finish_listen(Fin::Gone);
                drop(st);
                stop_countdown(self);
                self.rebuild();
                return;
            }
            CapEvent::NeverConnected(why) => {
                if let Some(stop) = &st.cap_stop {
                    stop.store(true, Ordering::SeqCst);
                }
                st.cap = Some(Cap::Finished(Fin::NeverConnected(why)));
                drop(st);
                stop_countdown(self);
                self.rebuild();
                return;
            }
        }
        drop(st);
        self.rebuild();
    }

    /// A second of the Listen's countdown. Past 65 s and 15 more without the helper's Done:
    /// the helper is taken as gone.
    fn tick(&self, epoch: u64) {
        let mut st = self.st.borrow_mut();
        if st.cap_epoch != epoch {
            return;
        }
        st.cap_secs += 1;
        if let Some(Cap::Listening { left, stopping }) = st.cap.clone() {
            st.cap = Some(Cap::Listening { left: left.saturating_sub(1), stopping });
        }
        let overdue = st.cap_secs > crate::helper::LISTEN.as_secs() as u32 + 15;
        drop(st);
        if overdue {
            if let Some(stop) = &self.st.borrow().cap_stop {
                stop.store(true, Ordering::SeqCst);
            }
            self.capture_event(epoch, CapEvent::Gone);
            return;
        }
        self.rebuild();
    }

    // ---------- toasts ----------

    /// A toast, bottom right: errors stay 10 s, the rest 5 s. With `reveal` it offers "Show".
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(crate::text::clean_max(text, 400)), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.ui().is_some_and(|ui| ui.get_about_open()) {
                a.drop_toast(id);
            }
        });
    }

    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }
}

/// Replace a model's rows in place (row by row where they changed, so the list keeps its
/// scroll and focus).
fn set_model<T: Clone + PartialEq + 'static>(m: &VecModel<T>, rows: Vec<T>) {
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i < m.row_count() {
            if m.row_data(i).as_ref() != Some(&r) {
                m.set_row_data(i, r);
            }
        } else {
            m.push(r);
        }
    }
    while m.row_count() > n {
        m.remove(m.row_count() - 1);
    }
}
