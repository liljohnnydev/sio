use crate::config::Config;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct TrapEntry {
    pub time: String,
    pub ip: String,
    pub level: String,
    pub reason: String,
}

pub struct AppState {
    pub cfg: Config,
    pub guard_enabled: bool,
    pub traps: Vec<TrapEntry>,
    pub protected_paths: Vec<String>,
    pub allowlist: Vec<String>,
    pub status: String,
}

impl AppState {
    pub fn new() -> Self {
        let cfg = Config::default();
        let protected_paths = cfg.protected_paths.iter().map(|p| p.display().to_string()).collect();
        let allowlist = cfg.allowlist_ips.clone();
        Self {
            cfg,
            guard_enabled: false,
            traps: Vec::new(),
            protected_paths,
            allowlist,
            status: "Idle".to_string(),
        }
    }
}

pub type SharedState = Arc<Mutex<AppState>>;