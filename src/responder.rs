use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let mut c = Command::new(cmd);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let o = c.args(args).output().map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&o.stderr).to_string())
    }
}

pub fn block_ip(ip: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let name_in = format!("SIO-BLOCK-IN-{}", ip.replace(['.', ':'], "-"));
        let name_out = format!("SIO-BLOCK-OUT-{}", ip.replace(['.', ':'], "-"));
        let _ = run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}", name_in), "dir=in", "action=block", &format!("remoteip={}", ip)]);
        let _ = run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}", name_out), "dir=out", "action=block", &format!("remoteip={}", ip)]);
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = run("iptables", &["-A", "INPUT", "-s", ip, "-j", "DROP"]);
        let _ = run("iptables", &["-A", "OUTPUT", "-d", ip, "-j", "DROP"]);
        Ok(())
    }
}

pub fn disconnect_connection(ip: &str) -> Result<(), String> {
    // Pull the plug on that specific connection: block the remote IP.
    block_ip(ip)
}

pub fn cut_internet() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        // Block all outbound traffic.
        let _ = run("netsh", &["advfirewall", "firewall", "add", "rule", "name=SIO-CUT-INTERNET", "dir=out", "action=block", "profile=any"]);
        // Also disable common adapters is too destructive; firewall rule is enough.
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = run("iptables", &["-P", "OUTPUT", "DROP"]);
        Ok(())
    }
}

pub fn restore_internet() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", "name=SIO-CUT-INTERNET"]);
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = run("iptables", &["-P", "OUTPUT", "ACCEPT"]);
        Ok(())
    }
}

#[allow(dead_code)]
pub fn unblock_ip(ip: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let name_in = format!("SIO-BLOCK-IN-{}", ip.replace(['.', ':'], "-"));
        let name_out = format!("SIO-BLOCK-OUT-{}", ip.replace(['.', ':'], "-"));
        let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={}", name_in)]);
        let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={}", name_out)]);
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = run("iptables", &["-D", "INPUT", "-s", ip, "-j", "DROP"]);
        let _ = run("iptables", &["-D", "OUTPUT", "-d", ip, "-j", "DROP"]);
        Ok(())
    }
}