use crate::config::Config;
use std::collections::{HashMap, HashSet};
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
    pub trap_files: Vec<String>,
    pub protected_paths: Vec<String>,
    pub allowlist: Vec<String>,
    pub status: String,
    pub ip_scores: HashMap<String, u32>,
    pub vpn_ips: HashSet<String>,
    pub vpn_pids: HashSet<u32>,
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
            trap_files: Vec::new(),
            protected_paths,
            allowlist,
            status: "Idle".to_string(),
            ip_scores: HashMap::new(),
            vpn_ips: HashSet::new(),
            vpn_pids: HashSet::new(),
        }
    }
}

pub type SharedState = Arc<Mutex<AppState>>;