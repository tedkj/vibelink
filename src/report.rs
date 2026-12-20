//! Copy report and Save report: the whole page as aligned plain text. The adapter, the
//! verdict, every layer with its state, finding, notes and every field, the LLDP/CDP fields,
//! the frames as they came (hex, so a capture can be checked by hand), the time it was
//! checked, and "VibeLink <version>" (this build's) at the foot. Everything from outside was
//! cleaned when read.

use crate::layers::{Layer, State};
use crate::switch::Heard;
use crate::verdict::Verdict;

pub fn state_word(s: State) -> &'static str {
    match s {
        State::Checking => "checking",
        State::Ok => "ok",
        State::Info => "info",
        State::Warn => "warning",
        State::Fail => "BROKEN",
        State::Unknown => "unknown",
        State::Skipped => "not checked",
    }
}

/// Lines wrapped at `width` columns on spaces (a word longer than that stays whole).
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    for w in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + w.chars().count() > width {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(w);
    }
    if !line.is_empty() || out.is_empty() {
        out.push(line);
    }
    out
}

fn pad(s: &str, n: usize) -> String {
    let len = s.chars().count();
    if len >= n { format!("{s} ") } else { format!("{s}{}", " ".repeat(n - len)) }
}

/// The report. `adapter`: the picker's line; `checked`: when ("2026-10-22 14:02:11").
pub fn build(adapter: &str, checked: &str, verdict: &Verdict, layers: &[Layer], heard: &[Heard], version: &str) -> String {
    let mut o = String::new();
    o.push_str(&format!("VibeLink report · {checked}\n"));
    o.push_str(&format!("{}{adapter}\n\n", pad("Adapter", 12)));
    let mut first = true;
    for l in wrap(&verdict.text, 76) {
        o.push_str(&format!("{}{l}\n", pad(if first { "Verdict" } else { "" }, 12)));
        first = false;
    }
    for n in &verdict.notes {
        for (i, l) in wrap(n, 74).into_iter().enumerate() {
            o.push_str(&format!("{}{}{l}\n", pad("", 12), if i == 0 { "- " } else { "  " }));
        }
    }
    for layer in layers {
        o.push('\n');
        o.push_str(&format!("{}{}{}\n", pad(&layer.id.name().to_uppercase(), 12), pad(state_word(layer.state), 12), layer.line));
        if !layer.value.is_empty() {
            o.push_str(&format!("{}{}\n", pad("", 24), layer.value));
        }
        for n in &layer.notes {
            for l in wrap(n, 76) {
                o.push_str(&format!("{}{l}\n", pad("", 12)));
            }
        }
        for s in &layer.sections {
            o.push_str(&format!("  {}\n", s.title));
            let w = s.pairs.iter().map(|p| p.key.chars().count()).max().unwrap_or(0).clamp(10, 28) + 2;
            for p in &s.pairs {
                let mut lines = wrap(&p.value, 96usize.saturating_sub(w + 4).max(30)).into_iter();
                o.push_str(&format!("    {}{}\n", pad(&p.key, w), lines.next().unwrap_or_default()));
                for l in lines {
                    o.push_str(&format!("    {}{l}\n", pad("", w)));
                }
            }
        }
    }
    if !heard.is_empty() {
        o.push_str("\nFRAMES (as captured, hex)\n");
        for h in heard {
            o.push_str(&format!("  {} bytes from {} at {} s\n", h.raw.len(), crate::text::mac_text(&h.src), h.at_s));
            let hex: String = h.raw.iter().map(|b| format!("{b:02x}")).collect();
            for chunk in hex.as_bytes().chunks(64) {
                o.push_str(&format!("    {}\n", String::from_utf8_lossy(chunk)));
            }
        }
    }
    o.push_str(&format!("\nVibeLink {version}\n"));
    o
}
