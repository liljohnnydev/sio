#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod detector;
mod files;
mod monitor;
mod responder;
mod state;
mod traps;
mod vpn;

use config::Config;
use detector::{Level, Threat};

use state::{AppState, SharedState, TrapEntry};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use wry::WebViewBuilder;

#[derive(Clone)]
enum UserEvent {
    ShowMini,
    HideMini,
    Quit,
    Threat { ip: String, level: String, files: Vec<String> },
    UpdateUi,
    CloseWindow(tao::window::WindowId),
}

fn make_icon() -> tray_icon::Icon {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let i = ((y * size + x) * 4) as usize;
            rgba[i] = 15;
            rgba[i + 1] = 17;
            rgba[i + 2] = 21;
            rgba[i + 3] = 255;
            let dx = x as i32 - 16;
            let dy = y as i32 - 16;
            if dx * dx + dy * dy < 9 * 9 {
                rgba[i] = 74;
                rgba[i + 1] = 222;
                rgba[i + 2] = 128;
                rgba[i + 3] = 255;
            }
        }
    }
    tray_icon::Icon::from_rgba(rgba, size, size).unwrap()
}

fn state_json(st: &AppState) -> String {
    let traps: Vec<serde_json::Value> = st
        .traps
        .iter()
        .map(|t| {
            serde_json::json!({
                "time": t.time,
                "ip": t.ip,
                "level": t.level,
                "reason": t.reason,
            })
        })
        .collect();
    serde_json::json!({
        "guard_enabled": st.guard_enabled,
        "status": st.status,
        "protected_paths": st.protected_paths,
        "allowlist": st.allowlist,
        "traps": traps,
        "trap_files": st.trap_files,
    })
    .to_string()
}

fn warning_html(ip: &str, files: &[String]) -> String {
    let mut list = String::new();
    for f in files.iter().take(60) {
        list.push_str(&format!("<li>{}</li>", html_escape(f)));
    }
    if files.len() > 60 {
        list.push_str(&format!("<li>... and {} more</li>", files.len() - 60));
    }
    format!(
        r#"<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>SIO Warning</title>
<style>
  html,body{{margin:0;padding:0;height:100%;background:#0078d4;color:#fff;font-family:Segoe UI,system-ui,sans-serif;}}
  .wrap{{min-height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:40px;text-align:center;}}
  .shield{{font-size:90px;margin-bottom:10px;}}
  h1{{font-size:42px;font-weight:600;margin-bottom:10px;}}
  .sub{{font-size:18px;opacity:.9;margin-bottom:24px;max-width:700px;}}
  .ip{{font-family:Consolas,monospace;background:rgba(0,0,0,.25);padding:6px 12px;border-radius:6px;display:inline-block;margin-bottom:24px;}}
  .files{{background:rgba(0,0,0,.2);border-radius:8px;padding:16px;max-width:800px;width:100%;max-height:40vh;overflow:auto;text-align:left;}}
  .files h3{{margin-bottom:8px;font-size:14px;opacity:.9;}}
  .files ul{{list-style:none;font-size:13px;font-family:Consolas,monospace;}}
  .files li{{padding:2px 0;border-bottom:1px solid rgba(255,255,255,.1);word-break:break-all;}}
  .btn{{margin-top:28px;background:#fff;color:#0078d4;border:none;padding:12px 28px;border-radius:6px;font-weight:600;font-size:15px;cursor:pointer;}}
  .btn:hover{{background:#eef;}}
</style>
</head>
<body>
<div class="wrap">
  <div class="shield">&#128737;</div>
  <h1>Windows Security</h1>
  <div class="sub">SIO detected a serious threat. Your files may have been compromised. Internet has been cut and the attacker IP has been blocked.</div>
  <div class="ip">{ip}</div>
  <div class="files">
    <h3>Compromised files</h3>
    <ul>{list}</ul>
  </div>
  <button class="btn" onclick="window.ipc.postMessage('ack')">Acknowledge</button>
</div>
</body>
</html>"#,
        ip = html_escape(ip),
        list = list
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn now_str() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let s = secs % 86400;
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

fn handle_ipc(
    msg: &str,
    state: &SharedState,
    proxy: &EventLoopProxy<UserEvent>,
) {
    let v: serde_json::Value = match serde_json::from_str(msg) {
        Ok(v) => v,
        Err(_) => return,
    };
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "get_state" => {
            let _ = proxy.send_event(UserEvent::UpdateUi);
        }
        "toggle_guard" => {
            let mut st = state.lock().unwrap();
            st.guard_enabled = !st.guard_enabled;
            st.status = if st.guard_enabled { "Guarding".into() } else { "Idle".into() };
            drop(st);
            let _ = proxy.send_event(UserEvent::UpdateUi);
        }
        "restore_internet" => {
            thread::spawn(|| {
                let _ = responder::restore_internet();
            });
        }
        "hide_mini" => {
            let _ = proxy.send_event(UserEvent::HideMini);
        }
        "quit" => {
            let _ = proxy.send_event(UserEvent::Quit);
        }
        "scan_now" => {
            let cfg = state.lock().unwrap().cfg.clone();
            let st = state.clone();
            let proxy2 = proxy.clone();
            thread::spawn(move || {
                run_scan(&cfg, &st, &proxy2, None);
            });
        }
        #[cfg(debug_assertions)]
        "simulate_low" => {
            let cfg = state.lock().unwrap().cfg.clone();
            let st = state.clone();
            let proxy2 = proxy.clone();
            thread::spawn(move || {
                simulate_threat("low", &cfg, &st, &proxy2);
            });
        }
        #[cfg(debug_assertions)]
        "simulate_high" => {
            let cfg = state.lock().unwrap().cfg.clone();
            let st = state.clone();
            let proxy2 = proxy.clone();
            thread::spawn(move || {
                simulate_threat("high", &cfg, &st, &proxy2);
            });
        }
        _ => {}
    }
}

fn run_scan(
    cfg: &Config,
    state: &SharedState,
    proxy: &EventLoopProxy<UserEvent>,
    file_access: Option<&str>,
) {
    let raw_conns = monitor::list_connections();
    let (vpn_ips, vpn_pids) = {
        let st = state.lock().unwrap();
        (st.vpn_ips.clone(), st.vpn_pids.clone())
    };
    let conns: Vec<monitor::Connection> = raw_conns
        .into_iter()
        .filter(|c| {
            let lip = monitor::local_ip(c);
            let rip = monitor::remote_ip(c);
            if vpn_ips.contains(&lip) || vpn_ips.contains(&rip) {
                return false;
            }
            !matches!(c.pid, Some(p) if vpn_pids.contains(&p))
        })
        .collect();
    let threats = detector::assess_all(&conns, cfg, file_access);
    let mut notified = false;
    if threats.is_empty() {
        if let Some(note) = file_access {
            record_trap(
                state,
                "local file access",
                "High",
                &format!("score 100/100 - private/app file touched: {}", note),
            );
        }
    }
    for t in threats {
        let increased = {
            let mut st = state.lock().unwrap();
            let prev = st.ip_scores.insert(t.remote_ip.clone(), t.score).unwrap_or(0);
            t.score > prev
        };
        if !increased {
            continue;
        }
        let notify = if t.level == Level::High && !notified {
            notified = true;
            true
        } else {
            false
        };
        handle_threat(t, cfg, state, proxy, notify);
    }
    let _ = proxy.send_event(UserEvent::UpdateUi);
}

#[cfg(debug_assertions)]
fn simulate_threat(level: &str, cfg: &Config, state: &SharedState, proxy: &EventLoopProxy<UserEvent>) {
    let fake_ip = "203.0.113.66".to_string();
    let threat = Threat {
        level: if level == "high" { Level::High } else { Level::Low },
        remote_ip: fake_ip,
        reason: format!("score {}/100 - simulated {} threat", if level == "high" { 90 } else { 5 }, level),
        score: if level == "high" { 90 } else { 5 },
        connections: if level == "high" { 5 } else { 1 },
    };
    handle_threat(threat, cfg, state, proxy, true);
}

fn handle_threat(
    t: Threat,
    cfg: &Config,
    state: &SharedState,
    proxy: &EventLoopProxy<UserEvent>,
    notify: bool,
) {
    let level_str = match t.level {
        Level::Low => "Low",
        Level::High => "High",
    }
    .to_string();
    match t.level {
        Level::Low => {}
        Level::High => {
            let _ = responder::cut_internet();
            let _ = responder::block_ip(&t.remote_ip);
        }
    }
    let files: Vec<String> = if t.level == Level::High {
        files::recent_changes(&cfg.protected_paths, Duration::from_secs(cfg.recent_window_secs))
            .iter()
            .map(|f| f.path.display().to_string())
            .collect()
    } else {
        Vec::new()
    };

    record_trap(state, &t.remote_ip, &level_str, &t.reason);

    if t.level == Level::High && notify {
        let _ = proxy.send_event(UserEvent::Threat {
            ip: t.remote_ip.clone(),
            level: level_str,
            files,
        });
    }
    let _ = proxy.send_event(UserEvent::UpdateUi);
}

fn record_trap(state: &SharedState, ip: &str, level: &str, reason: &str) {
    let mut st = state.lock().unwrap();
    st.traps.push(TrapEntry {
        time: now_str(),
        ip: ip.to_string(),
        level: level.to_string(),
        reason: reason.to_string(),
    });
    if st.traps.len() > 100 {
        st.traps.remove(0);
    }
}

struct GuardWatch {
    planted: Vec<traps::TrapFile>,
    baseline: std::collections::HashMap<std::path::PathBuf, std::time::SystemTime>,
}

fn guard_loop(
    state: SharedState,
    proxy: EventLoopProxy<UserEvent>,
    watch: Arc<Mutex<GuardWatch>>,
) {
    let mut was_enabled = false;
    loop {
        thread::sleep(Duration::from_secs(3));
        let enabled = state.lock().unwrap().guard_enabled;
        if !enabled {
            was_enabled = false;
            continue;
        }
        let cfg = state.lock().unwrap().cfg.clone();
        let mut file_hits: Vec<String> = Vec::new();
        {
            let mut w = watch.lock().unwrap();
            if !was_enabled {
                w.baseline = files::snapshot(&cfg.protected_paths);
                was_enabled = true;
            }
            for path in traps::check_tripped(&mut w.planted) {
                file_hits.push(format!("decoy trap {}", path));
            }
            let changes = files::changed_since(&w.baseline, &cfg.protected_paths);
            if !changes.is_empty() {
                w.baseline = files::snapshot(&cfg.protected_paths);
                let listed: Vec<String> = changes
                    .iter()
                    .take(3)
                    .map(|p| p.display().to_string())
                    .collect();
                file_hits.push(format!("protected file changed: {}", listed.join(", ")));
            }
        }
        let note = if file_hits.is_empty() {
            None
        } else {
            Some(file_hits.join("; "))
        };
        run_scan(&cfg, &state, &proxy, note.as_deref());
    }
}

fn mini_html() -> String {
    let debug_buttons = if cfg!(debug_assertions) {
        r#"<div class="row" style="margin-top:10px;">
          <button class="btn secondary" onclick="post('simulate_low')">Sim low</button>
          <button class="btn secondary" onclick="post('simulate_high')">Sim high</button>
        </div>"#
    } else {
        ""
    };
    r#"<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>SIO</title>
<style>
  :root { --bg:#0b1017; --panel:#121a24; --border:#1f2b38; --green:#4ade80; --green2:#22c55e; --red:#f87171; --text:#e6e9ef; --muted:#8b93a7; }
  *{box-sizing:border-box;margin:0;padding:0;font-family:Segoe UI,system-ui,sans-serif;}
  body{background:var(--bg);color:var(--text);height:100vh;overflow:hidden;display:flex;flex-direction:column;user-select:none;}
  header{height:48px;display:flex;align-items:center;gap:10px;padding:0 12px;background:#0d141d;border-bottom:1px solid var(--border);position:relative;z-index:20;}
  .burger{width:32px;height:32px;border-radius:8px;border:1px solid var(--border);background:#131c27;color:var(--green);cursor:pointer;font-size:15px;line-height:1;display:flex;align-items:center;justify-content:center;}
  .burger:hover{background:#1a2634;}
  .brand{font-weight:700;font-size:16px;color:var(--green);display:flex;align-items:center;gap:8px;letter-spacing:.4px;}
  .dot{width:9px;height:9px;border-radius:50%;background:#64748b;}
  .dot.on{background:var(--green);box-shadow:0 0 8px var(--green);}
  #headStatus{margin-left:auto;font-size:10px;letter-spacing:.8px;text-transform:uppercase;color:var(--muted);border:1px solid var(--border);padding:3px 8px;border-radius:999px;}
  #headStatus.on{color:var(--green);border-color:rgba(74,222,128,.45);}
  nav.drawer{position:absolute;top:48px;left:0;bottom:0;width:192px;background:#0d141d;border-right:1px solid var(--border);padding:10px;display:flex;flex-direction:column;gap:4px;transform:translateX(-105%);transition:transform .18s ease;z-index:15;}
  nav.drawer.open{transform:translateX(0);box-shadow:10px 0 28px rgba(0,0,0,.5);}
  .drawer-item{padding:11px 12px;border-radius:8px;color:var(--muted);font-size:13px;font-weight:600;cursor:pointer;}
  .drawer-item:hover{background:#151f2c;color:var(--text);}
  .drawer-item.active{background:#14261e;color:var(--green);}
  main{flex:1;position:relative;overflow:hidden;}
  .section{position:absolute;inset:0;overflow-y:auto;padding:14px;display:none;}
  .section.active{display:block;}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px;margin-bottom:12px;}
  .card h2{font-size:11px;margin-bottom:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.7px;}
  .toggle-row{display:flex;align-items:center;justify-content:space-between;}
  .toggle{width:52px;height:28px;border-radius:14px;background:#2a3242;position:relative;cursor:pointer;transition:.2s;flex:none;}
  .toggle.on{background:var(--green2);}
  .toggle .knob{width:22px;height:22px;border-radius:50%;background:#fff;position:absolute;top:3px;left:3px;transition:.2s;}
  .toggle.on .knob{left:27px;}
  .status{font-size:12px;color:var(--muted);}
  .status.on{color:var(--green);}
  .btn{background:var(--green2);color:#08110c;border:none;padding:8px 13px;border-radius:8px;cursor:pointer;font-weight:600;font-size:12px;}
  .btn:hover{filter:brightness(1.1);}
  .btn.secondary{background:#232d3b;color:var(--text);}
  .btn.danger{background:var(--red);color:#160909;}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}
  .file{display:flex;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;}
  .file:last-child{border-bottom:none;}
  .file .fdot{width:7px;height:7px;border-radius:50%;background:var(--green);flex:none;box-shadow:0 0 6px rgba(74,222,128,.7);}
  .file .fname{font-family:Consolas,monospace;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  .file .tag{margin-left:auto;font-size:9px;letter-spacing:.7px;color:var(--green);border:1px solid rgba(74,222,128,.35);padding:2px 6px;border-radius:999px;flex:none;}
  .trap{padding:8px 0;border-bottom:1px solid var(--border);font-size:11px;line-height:1.5;}
  .trap:last-child{border-bottom:none;}
  .trap .ip{color:var(--red);font-family:Consolas,monospace;word-break:break-all;}
  .trap .level{font-weight:700;}
  .level.high{color:var(--red);}
  .level.low{color:#fbbf24;}
  .empty{color:var(--muted);font-size:12px;padding:6px 0;}
  .paths div{font-size:12px;padding:5px 0;border-bottom:1px dashed var(--border);color:var(--text);word-break:break-all;}
  .paths div:last-child{border-bottom:none;}
  .hint{font-size:11px;color:var(--muted);line-height:1.5;margin-top:6px;}
</style>
</head>
<body>
  <header>
    <button class="burger" id="menuBtn" title="Menu">&#9776;</button>
    <div class="brand"><span class="dot" id="brandDot"></span> SIO</div>
    <div id="headStatus">GUARD OFF</div>
  </header>
  <nav class="drawer" id="drawer">
    <div class="drawer-item active" data-sec="security">Security</div>
    <div class="drawer-item" data-sec="history">History</div>
    <div class="drawer-item" data-sec="settings">Settings</div>
  </nav>
  <main>
    <section class="section active" id="sec-security">
      <div class="card">
        <h2>Protection</h2>
        <div class="toggle-row">
          <div>
            <div style="font-weight:600;font-size:13px;margin-bottom:2px;">Security Guard</div>
            <div class="status" id="guardStatus">Disabled</div>
          </div>
          <div class="toggle" id="guardToggle"><div class="knob"></div></div>
        </div>
      </div>
      <div class="card">
        <h2>Quick actions</h2>
        <div class="row">
          <button class="btn" onclick="post('scan_now')">Scan now</button>
          <button class="btn secondary" onclick="post('restore_internet')">Restore internet</button>
        </div>
        @@DEBUG@@
      </div>
      <div class="card">
        <h2>Traps</h2>
        <div style="font-size:13px;"><span id="trapCount">0</span> decoy files planted</div>
        <div class="hint" id="trapFolder"></div>
        <div class="row" style="margin-top:10px;">
          <button class="btn secondary" onclick="showSection('history')">View traps</button>
        </div>
      </div>
    </section>
    <section class="section" id="sec-history">
      <div class="card">
        <h2>Trap files</h2>
        <div id="trapList"></div>
      </div>
      <div class="card">
        <h2>History</h2>
        <div id="historyList"></div>
      </div>
    </section>
    <section class="section" id="sec-settings">
      <div class="card">
        <h2>Protected paths</h2>
        <div class="paths" id="paths"></div>
      </div>
      <div class="card">
        <h2>Allow-listed IPs</h2>
        <div class="paths" id="allowlist"></div>
      </div>
      <div class="row">
        <button class="btn danger" onclick="post('quit')">Quit SIO</button>
      </div>
    </section>
  </main>
<script>
  function post(cmd, data){ window.ipc.postMessage(JSON.stringify(Object.assign({cmd}, data||{}))); }
  function esc(s){ return String(s).replace(/[&<>"]/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
  function baseName(p){ return String(p).split(/[\\/]/).pop(); }
  function baseDir(p){ const s=String(p); const i=Math.max(s.lastIndexOf('\\'),s.lastIndexOf('/')); return i>=0?s.slice(0,i):''; }
  const drawer = document.getElementById('drawer');
  const menuBtn = document.getElementById('menuBtn');
  menuBtn.addEventListener('click', e=>{ e.stopPropagation(); drawer.classList.toggle('open'); });
  function showSection(name){
    document.querySelectorAll('.drawer-item').forEach(n=>n.classList.toggle('active', n.dataset.sec===name));
    document.querySelectorAll('.section').forEach(s=>s.classList.toggle('active', s.id==='sec-'+name));
    drawer.classList.remove('open');
  }
  document.querySelectorAll('.drawer-item').forEach(n=>n.addEventListener('click', ()=>showSection(n.dataset.sec)));
  document.addEventListener('click', e=>{
    if(!drawer.contains(e.target) && e.target!==menuBtn) drawer.classList.remove('open');
  });
  document.getElementById('guardToggle').addEventListener('click', ()=>post('toggle_guard'));
  function updateState(s){
    const on = s.guard_enabled;
    document.getElementById('guardToggle').classList.toggle('on', on);
    document.getElementById('guardStatus').textContent = on ? 'Enabled' : 'Disabled';
    document.getElementById('guardStatus').className = 'status' + (on?' on':'');
    document.getElementById('brandDot').classList.toggle('on', on);
    const hs = document.getElementById('headStatus');
    hs.textContent = on ? 'GUARD ON' : 'GUARD OFF';
    hs.className = on ? 'on' : '';
    const files = s.trap_files||[];
    document.getElementById('trapCount').textContent = files.length;
    document.getElementById('trapFolder').textContent = files.length ? baseDir(files[0]) : '';
    document.getElementById('trapList').innerHTML = files.length ? files.map(f=>
      `<div class="file"><span class="fdot"></span><span class="fname">${esc(baseName(f))}</span><span class="tag">ARMED</span></div>`
    ).join('') : '<div class="empty">No trap files planted.</div>';
    const hist = (s.traps||[]).slice().reverse();
    document.getElementById('historyList').innerHTML = hist.length ? hist.map(t=>
      `<div class="trap"><div><span class="level ${esc(String(t.level).toLowerCase())}">${esc(t.level)}</span> &middot; ${esc(t.time)}</div><div class="ip">${esc(t.ip)}</div><div>${esc(t.reason)}</div></div>`
    ).join('') : '<div class="empty">No history yet.</div>';
    const p = document.getElementById('paths'); p.innerHTML='';
    (s.protected_paths||[]).forEach(x=>{const d=document.createElement('div');d.textContent=x;p.appendChild(d);});
    const a = document.getElementById('allowlist'); a.innerHTML='';
    (s.allowlist||[]).forEach(x=>{const d=document.createElement('div');d.textContent=x;a.appendChild(d);});
  }
  post('get_state');
  setInterval(()=>post('get_state'), 2000);
</script>
</body>
</html>"#
        .replace("@@DEBUG@@", debug_buttons)
}

#[cfg(target_os = "windows")]
fn monitor_bounds(window: &Window) -> Option<((i32, i32, i32, i32), (i32, i32, i32, i32))> {
    use tao::platform::windows::WindowExtWindows;

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct MonitorInfo {
        size: u32,
        monitor: Rect,
        work: Rect,
        flags: u32,
    }

    unsafe extern "system" {
        fn MonitorFromWindow(hwnd: isize, flags: u32) -> isize;
        fn GetMonitorInfoW(monitor: isize, info: *mut MonitorInfo) -> i32;
    }

    unsafe {
        let monitor = MonitorFromWindow(window.hwnd(), 2);
        if monitor == 0 {
            return None;
        }
        let mut info: MonitorInfo = std::mem::zeroed();
        info.size = std::mem::size_of::<MonitorInfo>() as u32;
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return None;
        }
        Some((
            (info.monitor.left, info.monitor.top, info.monitor.right, info.monitor.bottom),
            (info.work.left, info.work.top, info.work.right, info.work.bottom),
        ))
    }
}

#[cfg(not(target_os = "windows"))]
fn monitor_bounds(_window: &Window) -> Option<((i32, i32, i32, i32), (i32, i32, i32, i32))> {
    None
}

fn position_panel(window: &Window) {
    let size = window.outer_size();
    if let Some((mon, work)) = monitor_bounds(window) {
        let taskbar_left = work.0 > mon.0;
        let taskbar_top = work.1 > mon.1;
        let x = if taskbar_left { work.0 } else { work.2 - size.width as i32 };
        let y = if taskbar_top { work.1 } else { work.3 - size.height as i32 };
        window.set_outer_position(tao::dpi::PhysicalPosition::new(x, y));
        return;
    }
    if let Some(mon) = window.current_monitor() {
        let pos = mon.position();
        let msize = mon.size();
        let x = pos.x + msize.width as i32 - size.width as i32;
        let y = pos.y + msize.height as i32 - size.height as i32 - 48;
        window.set_outer_position(tao::dpi::PhysicalPosition::new(x, y));
    }
}

#[cfg(target_os = "windows")]
mod single_instance {
    use std::ffi::c_void;

    unsafe extern "system" {
        fn CreateMutexW(attrs: *mut c_void, owner: i32, name: *const u16) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CreateEventW(
            attrs: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> *mut c_void;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> *mut c_void;
        fn SetEvent(event: *mut c_void) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn ResetEvent(event: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    const ERROR_ALREADY_EXISTS: u32 = 183;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const INFINITE: u32 = 0xFFFF_FFFF;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn acquire() -> Option<*mut c_void> {
        let name = wide("Local\\SIO_SINGLE_INSTANCE");
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
        let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if already {
            let ev = wide("Local\\SIO_SHOW_EVENT");
            let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, ev.as_ptr()) };
            if !event.is_null() {
                unsafe {
                    SetEvent(event);
                    CloseHandle(event);
                }
            }
            None
        } else {
            Some(handle)
        }
    }

    struct SendHandle(*mut c_void);
    unsafe impl Send for SendHandle {}
    impl SendHandle {
        fn get(&self) -> *mut c_void {
            self.0
        }
    }

    pub fn spawn_show_listener(proxy: tao::event_loop::EventLoopProxy<crate::UserEvent>) {
        let ev = wide("Local\\SIO_SHOW_EVENT");
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, ev.as_ptr()) };
        if event.is_null() {
            return;
        }
        let event = SendHandle(event);
        std::thread::spawn(move || loop {
            unsafe {
                WaitForSingleObject(event.get(), INFINITE);
                ResetEvent(event.get());
            }
            let _ = proxy.send_event(crate::UserEvent::ShowMini);
        });
    }
}

#[cfg(target_os = "windows")]
fn watch_outside_clicks(hwnd: isize, proxy: EventLoopProxy<UserEvent>) {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    unsafe extern "system" {
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindowRect(hwnd: isize, rect: *mut Rect) -> i32;
        fn GetCursorPos(pt: *mut Point) -> i32;
        fn GetAsyncKeyState(vkey: i32) -> i16;
    }

    let mut was_down = false;
    loop {
        thread::sleep(Duration::from_millis(80));
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                was_down = false;
                continue;
            }
            let down = (GetAsyncKeyState(0x01) as u16 & 0x8000) != 0;
            if down && !was_down {
                let mut pt = Point { x: 0, y: 0 };
                let mut r = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                GetCursorPos(&mut pt);
                GetWindowRect(hwnd, &mut r);
                let inside = pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom;
                if !inside {
                    let _ = proxy.send_event(UserEvent::HideMini);
                }
            }
            was_down = down;
        }
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    let _instance_handle = match single_instance::acquire() {
        Some(h) => h,
        None => return,
    };

    let state: SharedState = Arc::new(Mutex::new(AppState::new()));
    let cfg_paths = state.lock().unwrap().cfg.protected_paths.clone();
    let planted = traps::plant();
    let baseline = files::snapshot(&cfg_paths);
    {
        let mut st = state.lock().unwrap();
        st.trap_files = planted.iter().map(|t| t.path.display().to_string()).collect();
    }
    let watch = Arc::new(Mutex::new(GuardWatch { planted, baseline }));
    let base_allowlist = state.lock().unwrap().allowlist.clone();
    vpn::watch(state.clone(), base_allowlist);

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    #[cfg(target_os = "windows")]
    single_instance::spawn_show_listener(proxy.clone());

    // tray icon (click opens the anchored panel)
    let tray = tray_icon::TrayIconBuilder::new()
        .with_tooltip("SIO - Switch It Off")
        .with_icon(make_icon())
        .with_menu_on_left_click(false)
        .with_menu_on_right_click(false)
        .build()
        .unwrap();

    // Forward tray click events to the event loop.
    let proxy_tray = proxy.clone();
    thread::spawn(move || {
        loop {
            if let Ok(ev) = tray_icon::TrayIconEvent::receiver().try_recv() {
                use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                    let _ = proxy_tray.send_event(UserEvent::ShowMini);
                }
            }
            thread::sleep(Duration::from_millis(120));
        }
    });

    // anchored panel window (borderless, always on top, no taskbar entry)
    let panel_builder = WindowBuilder::new()
        .with_title("SIO")
        .with_inner_size(tao::dpi::LogicalSize::new(380.0, 560.0))
        .with_resizable(false)
        .with_decorations(false)
        .with_always_on_top(true);
    #[cfg(target_os = "windows")]
    let panel_builder = {
        use tao::platform::windows::WindowBuilderExtWindows;
        panel_builder.with_skip_taskbar(true)
    };
    let panel_window = panel_builder.build(&event_loop).unwrap();
    let panel_window_id = panel_window.id();
    panel_window.set_visible(false);

    let webview_slot: Arc<Mutex<Option<wry::WebView>>> = Arc::new(Mutex::new(None));

    let panel_ref = &panel_window;
    let state_for_ipc = state.clone();
    let proxy_for_ipc = proxy.clone();
    let handler = move |req: wry::http::Request<String>| {
        let body = req.into_body();
        handle_ipc(&body, &state_for_ipc, &proxy_for_ipc);
    };
    let panel_webview = WebViewBuilder::new()
        .with_html(mini_html())
        .with_ipc_handler(handler)
        .build(panel_ref)
        .unwrap();
    *webview_slot.lock().unwrap() = Some(panel_webview);

    // launch with the panel anchored to the tray corner
    position_panel(&panel_window);
    panel_window.set_visible(true);
    let _ = panel_window.set_focus();

    // close the panel when the user clicks anywhere outside it
    #[cfg(target_os = "windows")]
    {
        use tao::platform::windows::WindowExtWindows;
        let panel_hwnd = panel_window.hwnd();
        let proxy_click = proxy.clone();
        thread::spawn(move || watch_outside_clicks(panel_hwnd, proxy_click));
    }

    // spawn guard thread
    let state_guard = state.clone();
    let proxy_guard = proxy.clone();
    let watch_guard = watch.clone();
    thread::spawn(move || guard_loop(state_guard, proxy_guard, watch_guard));

    // warning window holder
    let warning_window_slot: Arc<Mutex<Option<(Window, wry::WebView)>>> = Arc::new(Mutex::new(None));

    let mut last_warning: Option<std::time::Instant> = None;

    event_loop.run(move |event, event_loop, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                window_id,
                ..
            } => {
                if window_id == panel_window_id {
                    panel_window.set_visible(false);
                } else {
                    *warning_window_slot.lock().unwrap() = None;
                }
            }
            Event::UserEvent(UserEvent::ShowMini) => {
                position_panel(&panel_window);
                panel_window.set_visible(true);
                let _ = panel_window.set_focus();
            }
            Event::UserEvent(UserEvent::HideMini) => {
                panel_window.set_visible(false);
            }
            Event::UserEvent(UserEvent::CloseWindow(_id)) => {
                if let Some((w, _)) = warning_window_slot.lock().unwrap().as_ref() {
                    w.set_visible(false);
                }
                *warning_window_slot.lock().unwrap() = None;
            }
            Event::UserEvent(UserEvent::Quit) => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::UpdateUi) => {
                let st = state.lock().unwrap();
                let json = state_json(&st);
                drop(st);
                if let Some(wv) = webview_slot.lock().unwrap().as_ref() {
                    let _ = wv.evaluate_script(&format!("window.updateState({})", json));
                }
            }
            Event::UserEvent(UserEvent::Threat { ip, level, files }) => {
                if level == "High" {
                    let allowed = last_warning
                        .map_or(true, |t| t.elapsed() >= Duration::from_secs(60));
                    if allowed {
                        last_warning = Some(std::time::Instant::now());
                        if let Some((old, _)) = warning_window_slot.lock().unwrap().take() {
                            old.set_visible(false);
                        }
                        let ww = WindowBuilder::new()
                            .with_title("SIO Warning")
                            .with_fullscreen(Some(tao::window::Fullscreen::Borderless(None)))
                            .with_always_on_top(true)
                            .build(event_loop)
                            .unwrap();
                        let html = warning_html(&ip, &files);
                        let ww_id = ww.id();
                        let proxy2 = proxy.clone();
                        let wv = WebViewBuilder::new()
                            .with_html(&html)
                            .with_ipc_handler(move |req: wry::http::Request<String>| {
                                let body = req.into_body();
                                if body.contains("ack") {
                                    let _ = proxy2.send_event(UserEvent::CloseWindow(ww_id));
                                }
                            })
                            .build(&ww)
                            .unwrap();
                        *warning_window_slot.lock().unwrap() = Some((ww, wv));
                    }
                }
            }
            _ => {}
        }
        let _ = tray;
    });
}
