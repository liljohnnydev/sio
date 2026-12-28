use crate::config::Config;
use crate::monitor::{self, Connection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Low,
    High,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Threat {
    pub level: Level,
    pub remote_ip: String,
    pub reason: String,
    pub score: u32,
    pub connections: usize,
}

/// Large boost applied only when private/app files are actually touched.
pub const FILE_ACCESS_BOOST: u32 = 75;
/// SIO Risk Score threshold that escalates an IP to a High threat.
pub const HIGH_THRESHOLD: u32 = 60;

pub fn assess_all(conns: &[Connection], cfg: &Config, file_access: Option<&str>) -> Vec<Threat> {
    // Group established external connections by remote IP.
    use std::collections::HashMap;
    let mut groups: HashMap<String, Vec<&Connection>> = HashMap::new();
    for c in conns {
        if c.state != "ESTABLISHED" && c.state != "STATELESS" {
            continue;
        }
        let ip = monitor::remote_ip(c);
        if !monitor::is_external(&ip) {
            continue;
        }
        if cfg.is_allowlisted(&ip) {
            continue;
        }
        groups.entry(ip).or_default().push(c);
    }

    let mut threats = Vec::new();
    for (ip, cs) in groups {
        // SIO Risk Score: plain external connections start low and only a
        // private/app file access pushes an IP over the High threshold.
        let mut score = 5u32;
        let mut notes = vec!["new external connection".to_string()];
        if cs.len() > 1 {
            let extra = ((cs.len() as u32 - 1) / 2).min(5);
            score += extra;
            notes.push(format!("{} parallel connections", cs.len()));
        }
        if cs.iter().any(|c| monitor::sensitive_port(c)) {
            score += 5;
            notes.push("sensitive remote port".to_string());
        }
        if let Some(note) = file_access {
            score = (score + FILE_ACCESS_BOOST).min(100);
            notes.push(format!("private/app file access ({})", note));
        }
        let level = if score >= HIGH_THRESHOLD { Level::High } else { Level::Low };
        let reason = format!("score {}/100 - {}", score, notes.join(", "));
        threats.push(Threat {
            level,
            remote_ip: ip,
            reason,
            score,
            connections: cs.len(),
        });
    }
    threats
}