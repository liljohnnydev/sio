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

pub fn assess_all(conns: &[Connection], cfg: &Config) -> Vec<Threat> {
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
        let mut score = 3u32; // unknown external ip
        if cs.iter().any(|c| monitor::sensitive_port(c)) {
            score += 2;
        }
        if cs.len() >= 3 {
            score += 2;
        }
        let level = if score >= 5 { Level::High } else { Level::Low };
        let reason = if score >= 5 {
            "multiple or sensitive-port connections from unknown external IP".to_string()
        } else {
            "single connection from unknown external IP".to_string()
        };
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