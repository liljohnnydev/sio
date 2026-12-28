use std::collections::HashSet;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::state::SharedState;

#[derive(Default, Clone)]
pub struct VpnInfo {
    pub ips: HashSet<String>,
    pub pids: HashSet<u32>,
}

fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

pub fn detect() -> VpnInfo {
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$adapterPat = 'VPN|WireGuard|OpenVPN|TAP-|TAP |TUN-|TUN |TUNNEL|Wintun|Tailscale|ZeroTier|Proton|Nord|Mullvad|AnyConnect|SSTP|L2TP|PPTP|IPSec|GlobalProtect'
$procPat = 'openvpn|^wg$|wireguard|protonvpn|proton-vpn|nordvpn|nordlynx|mullvad|tailscale|zerotier|anyconnect|cisco|forticlient|surfshark|expressvpn|windscribe|warp|tunnelbear|hotspot.?shield|globalprotect|pritunl|ivpn|vgc'
Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object {
  ($_.InterfaceAlias -match $adapterPat) -or ($_.InterfaceDescription -match $adapterPat)
} | ForEach-Object {
  if ($_.IPv4Address) { $_.IPv4Address | ForEach-Object { Write-Output ('IP ' + $_.IPAddress) } }
  if ($_.IPv4DefaultGateway) { $_.IPv4DefaultGateway | ForEach-Object { Write-Output ('IP ' + $_.NextHop) } }
}
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPat } | ForEach-Object { Write-Output ('PID ' + $_.Id) }
"#;
        let out = command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output();
        let mut info = VpnInfo::default();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                if let Some(ip) = line.strip_prefix("IP ") {
                    let ip = ip.trim();
                    if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                        info.ips.insert(ip.to_string());
                    }
                } else if let Some(pid) = line.strip_prefix("PID ") {
                    if let Ok(p) = pid.trim().parse::<u32>() {
                        info.pids.insert(p);
                    }
                }
            }
        }
        info
    }
    #[cfg(not(target_os = "windows"))]
    {
        VpnInfo::default()
    }
}

pub fn watch(state: SharedState, base_allowlist: Vec<String>) {
    thread::spawn(move || loop {
        let info = detect();
        {
            let mut st = state.lock().unwrap();
            st.vpn_ips = info.ips.clone();
            st.vpn_pids = info.pids.clone();
            let mut allow = base_allowlist.clone();
            let mut extra: Vec<String> = info.ips.iter().cloned().collect();
            extra.sort();
            for ip in extra {
                if !allow.contains(&ip) {
                    allow.push(ip);
                }
            }
            st.cfg.allowlist_ips = allow.clone();
            st.allowlist = allow;
        }
        thread::sleep(Duration::from_secs(15));
    });
}

#[allow(dead_code)]
pub fn is_vpn_connection(
    info: &VpnInfo,
    local_ip: &str,
    remote_ip: &str,
    pid: Option<u32>,
) -> bool {
    if info.ips.contains(local_ip) || info.ips.contains(remote_ip) {
        return true;
    }
    matches!(pid, Some(p) if info.pids.contains(&p))
}

#[allow(dead_code)]
pub type SharedVpnInfo = Arc<std::sync::Mutex<VpnInfo>>;
