mod alert;
mod config;
mod detector;
mod files;
mod monitor;
mod responder;

use config::Config;
use detector::{Level, Threat};
use files::FileEvent;
use std::env;
use std::thread;
use std::time::Duration;

fn print_help() {
    println!("SIO - Switch It Off (lightweight security guard)");
    println!();
    println!("Usage:");
    println!("  sio run                 Run the guard daemon (monitors connections).");
    println!("  sio scan                One-shot scan and respond.");
    println!("  sio simulate low        Simulate a low-level threat.");
    println!("  sio simulate high       Simulate a high-level threat.");
    println!("  sio restore             Restore internet and unblock (cleanup).");
    println!("  sio status              Show config and protected paths.");
    println!("  sio help                Show this help.");
}

fn handle_threat(t: &Threat, cfg: &Config) {
    match t.level {
        Level::Low => {
            println!("[SIO] LOW threat from {} ({}) - disconnecting connection.", t.remote_ip, t.reason);
            match responder::disconnect_connection(&t.remote_ip) {
                Ok(_) => println!("[SIO] Connection to {} blocked.", t.remote_ip),
                Err(e) => println!("[SIO] block failed (need admin?): {}", e),
            }
        }
        Level::High => {
            println!("[SIO] HIGH threat from {} ({}) - cutting internet and blocking IP.", t.remote_ip, t.reason);
            // 1. cut internet + block ip BEFORE warning screen
            let _ = responder::cut_internet();
            let _ = responder::block_ip(&t.remote_ip);
            println!("[SIO] Internet cut. IP {} blocked.", t.remote_ip);

            // 2. gather compromised files
            let recent = files::recent_changes(&cfg.protected_paths, Duration::from_secs(cfg.recent_window_secs));
            let events: Vec<FileEvent> = recent;

            // 3. show warning screen
            alert::show_warning(&t.remote_ip, &events);
        }
    }
}

fn do_scan(cfg: &Config) {
    let conns = monitor::list_connections();
    let threats = detector::assess_all(&conns, cfg);
    if threats.is_empty() {
        println!("[SIO] No suspicious connections detected.");
        return;
    }
    for t in threats {
        handle_threat(&t, cfg);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let cfg = Config::default();

    match cmd {
        "run" => {
            println!("[SIO] Guard started. Monitoring every {} ms.", cfg.scan_interval_ms);
            println!("[SIO] Protected paths:");
            for p in &cfg.protected_paths {
                println!("  - {}", p.display());
            }
            loop {
                let conns = monitor::list_connections();
                let threats = detector::assess_all(&conns, &cfg);
                for t in threats {
                    handle_threat(&t, &cfg);
                }
                thread::sleep(Duration::from_millis(cfg.scan_interval_ms));
            }
        }
        "scan" => do_scan(&cfg),
        "simulate" => {
            let level = args.get(2).map(|s| s.as_str()).unwrap_or("low");
            let fake_ip = "203.0.113.66".to_string();
            let threat = Threat {
                level: if level == "high" { Level::High } else { Level::Low },
                remote_ip: fake_ip,
                reason: format!("simulated {} threat", level),
                score: if level == "high" { 7 } else { 3 },
                connections: if level == "high" { 5 } else { 1 },
            };
            handle_threat(&threat, &cfg);
        }
        "restore" => {
            let _ = responder::restore_internet();
            println!("[SIO] Internet restored (firewall rule removed).");
            println!("[SIO] Note: per-IP block rules remain; use unblock manually if needed.");
        }
        "status" => {
            println!("[SIO] Protected paths:");
            for p in &cfg.protected_paths {
                println!("  - {}", p.display());
            }
            println!("[SIO] Allowlisted IPs: {:?}", cfg.allowlist_ips);
            println!("[SIO] Scan interval: {} ms", cfg.scan_interval_ms);
            println!("[SIO] Recent window: {} s", cfg.recent_window_secs);
        }
        _ => print_help(),
    }
}