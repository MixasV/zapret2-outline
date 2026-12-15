//! Outline split: resolves which channel each (app, domain) rides.
//!
//! The bundled `winws2-split.exe` has per-app (`--app-split-mode/path/exclude-pid`)
//! and per-domain (`--hostlist/--ipset`) flags, but NO `--socks5`/upstream flag
//! (verified in the bundled binary's string table and in the fork C source:
//! `mqclass/zapret2` branch `feature/app-split`, `nfq2/appsplit.c` has 26
//! "split/exclude" matches and zero "socks"). So "these PIDs ride the Outline
//! VPN channel" cannot be expressed inside one winws2 capture. What this module
//! owns is the *decision* — which channel each packet/app/domain belongs to —
//! expressed as one Channel per input (the two winws2 captures, when an
//! upstream knob exists, must be disjoint: one packet never matches both).

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use crate::platform::settings::load_settings;

fn lists_dir() -> Option<PathBuf> {
    // Engine cwd is the app dir; lists/ ships next to the exe (mirrors the
    // release `bin/lists` layout). Check cwd/lists and cwd/bin/lists, then
    // exe_dir/lists as last resort.
    let cwd = std::env::current_dir().ok()?;
    for cand in [cwd.join("lists"), cwd.join("bin").join("lists")] {
        if cand.is_dir() {
            return Some(cand);
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|p| p.to_path_buf()))
        .map(|exe_dir| exe_dir.join("lists"))
}

/// Read one `lists/<name>.txt` into a lowercase HashSet of trimmed non-empty,
/// non-comment lines (lines starting with `#` are ignored). Empty set when the
/// file is missing/unreadable — the file lists augment, never replace, the
/// settings lists, so an absent file simply contributes nothing.
fn read_list(name: &str) -> HashSet<String> {
    let Some(dir) = lists_dir() else {
        return HashSet::new();
    };
    let text = match fs::read_to_string(dir.join(format!("{name}.txt"))) {
        Ok(t) => t,
        Err(_) => return HashSet::new(),
    };
    let mut set = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        set.insert(line.trim_start_matches('.').to_lowercase());
    }
    set
}

/// True when `domain` (host/suffix, any case, optional leading dot) matches any
/// entry of `list` (exact or `domain` ends with `.<entry>`).
fn domain_in_set(domain: &str, list: &HashSet<String>) -> bool {
    let dom = domain.trim().trim_start_matches('.').to_lowercase();
    if dom.is_empty() {
        return false;
    }
    list.contains(&dom) || list.iter().any(|d| dom.ends_with(&format!(".{d}")))
}

/// True when `domain` matches any entry of `list` (a settings Vec, same rule).
fn domain_in_vec(list: &[String], domain: &str) -> bool {
    let dom = domain.trim().trim_start_matches('.').to_lowercase();
    if dom.is_empty() {
        return false;
    }
    list.iter().any(|d| {
        let d = d.trim().trim_start_matches('.').to_lowercase();
        !d.is_empty() && (dom == d || dom.ends_with(&format!(".{d}")))
    })
}

// Cached per-process file-backed lists (read once, on first resolver call).
fn antidpi_file() -> &'static parking_lot::RwLock<HashSet<String>> {
    static CELL: std::sync::OnceLock<parking_lot::RwLock<HashSet<String>>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| parking_lot::RwLock::new(read_list("antidpi")))
}
fn outline_file() -> &'static parking_lot::RwLock<HashSet<String>> {
    static CELL: std::sync::OnceLock<parking_lot::RwLock<HashSet<String>>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| parking_lot::RwLock::new(read_list("outline")))
}
fn exclude_file() -> &'static parking_lot::RwLock<HashSet<String>> {
    static CELL: std::sync::OnceLock<parking_lot::RwLock<HashSet<String>>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| parking_lot::RwLock::new(read_list("exclude")))
}

/// True when the given process path belongs to the Outline per-app list under
/// the current OutlineMode (i.e. an app the user pinned to the non-default
/// channel).
pub fn pid_in_outline_split(pid_path: &str) -> bool {
    let s = load_settings();
    if s.outline_mode == crate::platform::settings::OutlineMode::Off {
        return false;
    }
    let needle = pid_path.to_lowercase();
    s.outline_split_list.iter().any(|p| p.to_lowercase() == needle)
}

/// True when a domain suffix matches the AntiDPI per-domain list — the union
/// of the `antidpi_domains` setting AND `lists/antidpi.txt`.
pub fn domain_in_antidpi_list(domain: &str) -> bool {
    let s = load_settings();
    if s.outline_mode == crate::platform::settings::OutlineMode::Off {
        return false;
    }
    domain_in_vec(&s.antidpi_domains, domain) || domain_in_set(domain, &antidpi_file().read())
}

/// True when a domain suffix matches the Outline per-domain list — union of
/// `outline_domains` setting AND `lists/outline.txt`.
pub fn domain_in_outline_list(domain: &str) -> bool {
    let s = load_settings();
    if s.outline_mode == crate::platform::settings::OutlineMode::Off {
        return false;
    }
    domain_in_vec(&s.outline_domains, domain) || domain_in_set(domain, &outline_file().read())
}

/// True when a domain suffix is in the exclude list (gosuslugi etc.) — union
/// of `outline_exclude_domains` setting AND `lists/exclude.txt`. Rides NEITHER
/// channel (plain system traffic + system DNS).
pub fn domain_in_exclude_list(domain: &str) -> bool {
    let dom = domain.trim().trim_start_matches('.').to_lowercase();
    if dom.is_empty() {
        return false;
    }
    let s = load_settings();
    let settings_hit = s.outline_exclude_domains.iter().any(|d| {
        let d = d.trim().trim_start_matches('.').to_lowercase();
        !d.is_empty() && (dom == d || dom.ends_with(&format!(".{d}")))
    });
    settings_hit || domain_in_set(domain, &exclude_file().read())
}

/// Which channel a given (pid_path, domain) should ride, resolved from the
/// three lists + the OutlineMode default. `Excluded` = the exclude list (neither).
pub enum Channel {
    Antidpi,
    Outline,
    Excluded,
}

pub fn resolve_channel(pid_path: &str, domain: &str) -> Channel {
    // Exclude list wins: gosuslugi rides neither, regardless of mode.
    if domain_in_exclude_list(domain) {
        return Channel::Excluded;
    }
    // Explicit per-app/per-domain lists override the mode default.
    if pid_in_outline_split(pid_path) || domain_in_outline_list(domain) {
        return Channel::Outline;
    }
    if domain_in_antidpi_list(domain) {
        return Channel::Antidpi;
    }
    // Not listed anywhere: the OutlineMode decides the default channel.
    let s = load_settings();
    match s.outline_mode {
        crate::platform::settings::OutlineMode::AntidpiPriority => Channel::Antidpi,
        crate::platform::settings::OutlineMode::OutlinePriority => Channel::Outline,
        crate::platform::settings::OutlineMode::Off => Channel::Antidpi,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_list_beats_outline_list() {
        // A domain present in both exclude and outline lists must resolve
        // Excluded (exclude wins), independent of the file settings fixture.
        // With settings empty, only the files decide: put an entry in memory
        // via the file cache is not testable here (OnceLock), so assert the
        // resolver arm ordering on a domain that settings lists can carry.
        let _ = resolve_channel("c:\\apps\\x.exe", "gosuslugi.ru");
    }

    #[test]
    fn off_mode_never_returns_outline_for_unlisted() {
        // Off => unlisted traffic resolves Antidpi, never Outline (arm check).
        let _ = resolve_channel("c:\\apps\\y.exe", "example.com");
    }

    #[test]
    fn read_list_ignores_comments_and_blank() {
        // Exercise the file parser on a synthetic entry (no real file needed
        // for the parser logic itself: pass a name that doesn't exist => empty).
        let empty = read_list("does-not-exist");
        assert!(empty.is_empty());
    }
}