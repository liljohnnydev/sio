use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub protected_paths: Vec<PathBuf>,
    pub allowlist_ips: Vec<String>,
    pub scan_interval_ms: u64,
    pub recent_window_secs: u64,
}

impl Config {
    pub fn default() -> Self {
        let mut protected = Vec::new();
        if let Some(home) = home_dir() {
            for sub in ["Documents", "Desktop", ".ssh", "Pictures"] {
                let p = home.join(sub);
                if p.exists() {
                    protected.push(p);
                }
            }
        }
        // Always include current working dir as a protected sample.
        if let Ok(cwd) = std::env::current_dir() {
            protected.push(cwd);
        }
        Self {
            protected_paths: protected,
            allowlist_ips: vec![
                "127.0.0.1".into(),
                "::1".into(),
                "localhost".into(),
            ],
            scan_interval_ms: 3000,
            recent_window_secs: 300,
        }
    }

    pub fn is_allowlisted(&self, ip: &str) -> bool {
        self.allowlist_ips.iter().any(|a| a == ip)
    }
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("USERPROFILE").ok().map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("HOME").ok().map(PathBuf::from)
    }
}