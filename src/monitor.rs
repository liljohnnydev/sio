use std::process::Command;

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Connection {
    pub proto: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: Option<u32>,
}

pub fn list_connections() -> Vec<Connection> {
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(o) = command("netstat").args(["-ano"]).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                // Proto Local Remote State PID
                if parts.len() >= 4 && (parts[0] == "TCP" || parts[0] == "UDP") {
                    let proto = parts[0].to_string();
                    let local = parts[1].to_string();
                    let remote = parts[2].to_string();
                    let (state, pid) = if parts[0] == "TCP" {
                        (parts[3].to_string(), parts.get(4).and_then(|s| s.parse().ok()))
                    } else {
                        ("STATELESS".to_string(), parts.get(3).and_then(|s| s.parse().ok()))
                    };
                    out.push(Connection { proto, local, remote, state, pid });
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        // Try ss first, then netstat.
        let res = command("ss").args(["-tnp"]).output();
        if let Ok(o) = res {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    out.push(Connection {
                        proto: "TCP".to_string(),
                        local: parts[3].to_string(),
                        remote: parts[4].to_string(),
                        state: parts[1].to_string(),
                        pid: None,
                    });
                }
            }
        } else if let Ok(o) = command("netstat").args(["-tnp"]).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 && parts[0] == "tcp" {
                    out.push(Connection {
                        proto: "TCP".to_string(),
                        local: parts[3].to_string(),
                        remote: parts[4].to_string(),
                        state: parts[5].to_string(),
                        pid: None,
                    });
                }
            }
        }
    }
    out
}

fn host_of(addr: &str) -> String {
    let r = addr.trim();
    if r.starts_with('[') {
        if let Some(end) = r.find(']') {
            return r[1..end].to_string();
        }
    }
    if let Some(idx) = r.rfind(':') {
        return r[..idx].to_string();
    }
    r.to_string()
}

pub fn remote_ip(conn: &Connection) -> String {
    host_of(&conn.remote)
}

pub fn local_ip(conn: &Connection) -> String {
    host_of(&conn.local)
}

pub fn is_external(ip: &str) -> bool {
    if ip.is_empty() || ip == "*" || ip == "0.0.0.0" {
        return false;
    }
    // local ranges
    if ip == "127.0.0.1" || ip == "::1" || ip == "localhost" {
        return false;
    }
    if ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("169.254.") {
        return false;
    }
    if ip.starts_with("172.") {
        // 172.16-31
        if let Some(second) = ip.split('.').nth(1).and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return false;
            }
        }
    }
    if ip.starts_with("fe80") || ip.starts_with("fc") || ip.starts_with("fd") {
        return false;
    }
    true
}

pub fn sensitive_port(conn: &Connection) -> bool {
    let port = conn.local.rsplit(':').next().unwrap_or("").trim_matches(|c| c == ']' || c == '[');
    // check remote port too
    let rport = conn.remote.rsplit(':').next().unwrap_or("");
    let sensitive = ["445", "139", "3389", "22", "3306", "5432", "1433", "5900", "21", "23"];
    sensitive.iter().any(|p| *p == port || *p == rport)
}