//! The one sentence above the rows: the first layer that is broken, top down, in plain words,
//! then the warnings. "Checking…" until every layer that runs by itself has answered (the
//! Switch row waits for Listen and never holds the verdict back). A layer that could not be
//! checked is said as such, never counted as working.

use crate::layers::{Layer, LayerId, State};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub state: State,
    pub text: String,
    /// Warnings and what could not be checked, each a sentence, in layer order.
    pub notes: Vec<String>,
}

pub const CHECKING: &str = "Checking…";

/// The dependency chain, top down: each layer needs the one before it. Time, Wi-Fi and IPv6 are
/// off the chain (a wrong clock or a missing IPv6 breaks nothing below it here).
const CHAIN: [LayerId; 5] = [LayerId::Link, LayerId::Ip, LayerId::Gateway, LayerId::Dns, LayerId::Internet];

/// The verdict over `layers` (in display order). `ipv6_works`: the internet answered over
/// IPv6, said after an IPv4 failure ("DHCP did not answer…. IPv6 works.").
pub fn verdict(layers: &[Layer], ipv6_works: bool) -> Verdict {
    if layers.is_empty() {
        return Verdict { state: State::Fail, text: "No network adapter to check.".into(), notes: vec![] };
    }
    if layers.iter().any(|l| l.id != LayerId::Switch && l.state == State::Checking) {
        return Verdict { state: State::Checking, text: CHECKING.into(), notes: vec![] };
    }
    let fail = layers.iter().find(|l| l.state == State::Fail);
    // Every other broken layer that is a fault of its own is named too, right after the first
    // ("Also: …"): a second fault may have nothing to do with the first. A chain layer
    // below a failed chain layer is its consequence (no DHCP: no DNS server, no internet), so it
    // is not named again; its row still says its own state.
    let first_chain_fail = layers.iter().find(|l| l.state == State::Fail && CHAIN.contains(&l.id)).map(|l| l.id);
    let independent = |l: &&Layer| !CHAIN.contains(&l.id) || Some(l.id) == first_chain_fail;
    let also = |l: &Layer| format!("Also: {}", l.say.clone().unwrap_or_else(|| format!("{} is broken.", l.id.name())));
    // A layer that says the lead's own sentence ("Wi-Fi is off." on Link and on Wi-Fi) adds nothing.
    let lead_say = fail.and_then(|f| f.say.as_ref());
    let mut notes: Vec<String> = layers.iter().filter(|l| l.state == State::Fail && Some(l.id) != fail.map(|f| f.id) && (l.say.is_none() || l.say.as_ref() != lead_say)).filter(independent).map(also).collect();
    for l in layers {
        match l.state {
            State::Warn => notes.extend(l.say.clone()),
            State::Unknown => notes.push(l.say.clone().unwrap_or_else(|| format!("{} could not be checked.", l.id.name()))),
            _ => {}
        }
    }
    // A layer that was not asked because of a failure below it (Skipped) adds nothing.
    if let Some(f) = fail {
        let mut text = f.say.clone().unwrap_or_else(|| format!("{} is broken.", f.id.name()));
        if ipv6_works && matches!(f.id, LayerId::Ip | LayerId::Gateway) {
            text.push_str(" IPv6 works.");
        }
        return Verdict { state: State::Fail, text, notes };
    }
    let unknown = layers.iter().any(|l| l.state == State::Unknown && l.id != LayerId::Switch);
    let warn = layers.iter().any(|l| l.state == State::Warn);
    let (state, text) = if unknown {
        (State::Unknown, "No fault found, but not everything could be checked.".to_string())
    } else if warn {
        (State::Warn, "Everything answers, with warnings.".to_string())
    } else {
        (State::Ok, "Everything works, from the link to the internet.".to_string())
    };
    Verdict { state, text, notes }
}

/// "8 of 8 layers answered": the layers that run by themselves (and Switch once it listened).
pub fn answered(layers: &[Layer], listened: bool) -> (usize, usize) {
    let counted: Vec<&Layer> = layers.iter().filter(|l| l.id != LayerId::Switch || listened).collect();
    let done = counted.iter().filter(|l| l.state != State::Checking).count();
    (done, counted.len())
}
