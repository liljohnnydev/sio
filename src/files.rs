use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone)]
pub struct FileEvent {
    pub path: PathBuf,
    pub status: &'static str,
    pub when: SystemTime,
}

const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", ".cargo", "dist", "build"];

pub fn recent_changes(roots: &[PathBuf], window: Duration) -> Vec<FileEvent> {
    let now = SystemTime::now();
    // Dedupe roots: drop a root if it sits inside another root.
    let mut roots: Vec<PathBuf> = roots.to_vec();
    roots.sort_by_key(|p| p.components().count());
    let mut kept: Vec<PathBuf> = Vec::new();
    for r in roots {
        if kept.iter().any(|k| r.starts_with(k)) {
            continue;
        }
        kept.push(r);
    }

    let mut events = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for root in &kept {
        walk(root, 4, &mut |p| {
            if let Ok(meta) = fs::metadata(p) {
                if let Ok(mtime) = meta.modified() {
                    if let Ok(age) = now.duration_since(mtime) {
                        if age <= window {
                            let key = p.to_string_lossy().to_string();
                            if seen.insert(key) {
                                events.push(FileEvent {
                                    path: p.to_path_buf(),
                                    status: "modified",
                                    when: mtime,
                                });
                            }
                        }
                    }
                }
            }
        });
    }
    events.sort_by_key(|e| std::cmp::Reverse(e.when));
    events.truncate(200);
    events
}

fn dedupe_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = roots.to_vec();
    roots.sort_by_key(|p| p.components().count());
    let mut kept: Vec<PathBuf> = Vec::new();
    for r in roots {
        if kept.iter().any(|k| r.starts_with(k)) {
            continue;
        }
        kept.push(r);
    }
    kept
}

pub fn snapshot(roots: &[PathBuf]) -> HashMap<PathBuf, SystemTime> {
    let mut snap = HashMap::new();
    for root in dedupe_roots(roots) {
        walk(&root, 4, &mut |p| {
            if let Ok(meta) = fs::metadata(p) {
                if let Ok(mtime) = meta.modified() {
                    snap.insert(p.to_path_buf(), mtime);
                }
            }
        });
    }
    snap
}

pub fn changed_since(snap: &HashMap<PathBuf, SystemTime>, roots: &[PathBuf]) -> Vec<PathBuf> {
    let current = snapshot(roots);
    let mut changed = Vec::new();
    for (p, mtime) in &current {
        if snap.get(p).map_or(true, |old| old != mtime) {
            changed.push(p.clone());
        }
    }
    for p in snap.keys() {
        if !current.contains_key(p) {
            changed.push(p.clone());
        }
    }
    changed
}

fn walk(dir: &Path, depth: u32, cb: &mut dyn FnMut(&Path)) {
    if depth == 0 {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            cb(&path);
        } else if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if SKIP_DIRS.contains(&name) {
                continue;
            }
            if name.starts_with('.') && name != ".ssh" {
                continue;
            }
            walk(&path, depth - 1, cb);
        }
    }
}