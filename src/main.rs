#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod detector;
mod files;
mod monitor;
mod responder;
mod state;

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
    ShowMain,
    HideMain,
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
    })
    .to_string()
}

fn main_html() -> String {
    let base = r#"<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>SIO</title>
<style>
  :root { --bg:#0f1115; --panel:#161a22; --border:#232838; --green:#4ade80; --green2:#22c55e; --red:#f87171; --text:#e6e9ef; --muted:#8b93a7; }
  *{box-sizing:border-box;margin:0;padding:0;font-family:Segoe UI,system-ui,sans-serif;}
  body{background:var(--bg);color:var(--text);height:100vh;overflow:hidden;}
  .app{display:grid;grid-template-columns:220px 1fr;height:100vh;}
  .sidebar{background:var(--panel);border-right:1px solid var(--border);padding:18px 14px;display:flex;flex-direction:column;gap:6px;}
  .brand{font-weight:700;font-size:18px;color:var(--green);margin-bottom:14px;display:flex;align-items:center;gap:8px;}
  .brand .dot{width:10px;height:10px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green);}
  .nav{padding:10px 12px;border-radius:8px;cursor:pointer;color:var(--muted);font-size:14px;}
  .nav:hover{background:#1e2330;color:var(--text);}
  .nav.active{background:#1e2330;color:var(--green);}
  .main{padding:24px;overflow:auto;}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:18px;margin-bottom:16px;}
  .card h2{font-size:15px;margin-bottom:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;}
  .toggle-row{display:flex;align-items:center;justify-content:space-between;}
  .toggle{width:56px;height:30px;border-radius:15px;background:#2a2f3d;position:relative;cursor:pointer;transition:.2s;}
  .toggle.on{background:var(--green2);}
  .toggle .knob{width:24px;height:24px;border-radius:50%;background:#fff;position:absolute;top:3px;left:3px;transition:.2s;}
  .toggle.on .knob{left:29px;}
  .status{font-size:13px;color:var(--muted);}
  .status.on{color:var(--green);}
  .btn{background:var(--green2);color:#0b0f14;border:none;padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px;}
  .btn:hover{filter:brightness(1.1);}
  .btn.secondary{background:#2a2f3d;color:var(--text);}
  .btn.danger{background:var(--red);color:#0b0f14;}
  .trap{display:grid;grid-template-columns:150px 140px 70px 1fr;gap:8px;padding:8px 0;border-bottom:1px solid var(--border);font-size:13px;}
  .trap:last-child{border-bottom:none;}
  .trap .ip{color:var(--red);font-family:Consolas,monospace;}
  .trap .level{font-weight:600;}
  .level.high{color:var(--red);}
  .level.low{color:#fbbf24;}
  .empty{color:var(--muted);font-size:13px;padding:12px 0;}
  .paths{font-size:13px;color:var(--text);}
  .paths div{padding:4px 0;border-bottom:1px dashed var(--border);}
  input{background:#1e2330;border:1px solid var(--border);color:var(--text);padding:6px 10px;border-radius:6px;width:100%;margin-top:6px;}
  .section{display:none;}
  .section.active{display:block;}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;}
</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="brand"><span class="dot"></span> SIO</div>
    <div class="nav active" data-sec="dashboard">Dashboard</div>
    <div class="nav" data-sec="traps">Traps</div>
    <div class="nav" data-sec="settings">Settings</div>
    <div style="flex:1"></div>
    <div class="status" id="sidebarStatus">Idle</div>
  </aside>
  <main class="main">
    <section class="section active" id="sec-dashboard">
      <div class="card">
        <h2>Protection</h2>
        <div class="toggle-row">
          <div>
            <div style="font-weight:600;margin-bottom:4px;">Security Guard</div>
            <div class="status" id="guardStatus">Disabled</div>
          </div>
          <div class="toggle" id="guardToggle"><div class="knob"></div></div>
        </div>
      </div>
      <div class="card">
        <h2>Quick actions</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn" onclick="post('scan_now')">Scan now</button>
          <button class="btn secondary" onclick="post('restore_internet')">Restore internet</button>
          @@SIM@@
        </div>
      </div>
      <div class="card">
        <h2>Recent traps</h2>
        <div id="recentTraps"></div>
      </div>
    </section>
    <section class="section" id="sec-traps">
      <div class="card">
        <h2>Trapped connections</h2>
        <div id="trapList"></div>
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
    </section>
  </main>
</div>
<script>
  const ipc = window.ipc;
  function post(cmd, data){ ipc.postMessage(JSON.stringify(Object.assign({cmd}, data||{}))); }
  function updateState(s){
    const on = s.guard_enabled;
    document.getElementById('guardToggle').classList.toggle('on', on);
    document.getElementById('guardStatus').textContent = on ? 'Enabled' : 'Disabled';
    document.getElementById('guardStatus').className = 'status' + (on?' on':'');
    document.getElementById('sidebarStatus').textContent = on ? 'Guard: ON' : 'Guard: OFF';
    document.getElementById('sidebarStatus').className = 'status' + (on?' on':'');
    // paths
    const p = document.getElementById('paths'); p.innerHTML='';
    (s.protected_paths||[]).forEach(x=>{const d=document.createElement('div');d.textContent=x;p.appendChild(d);});
    const a = document.getElementById('allowlist'); a.innerHTML='';
    (s.allowlist||[]).forEach(x=>{const d=document.createElement('div');d.textContent=x;a.appendChild(d);});
    // traps
    renderTraps(s.traps||[]);
  }
  function renderTraps(list){
    const html = list.length ? list.map(t=>
      `<div class="trap"><div>${t.time}</div><div class="ip">${t.ip}</div><div class="level ${t.level.toLowerCase()}">${t.level}</div><div>${t.reason}</div></div>`
    ).join('') : '<div class="empty">No traps yet.</div>';
    document.getElementById('trapList').innerHTML = html;
    const recent = list.slice(-5).reverse();
    document.getElementById('recentTraps').innerHTML = recent.length ? recent.map(t=>
      `<div class="trap"><div>${t.time}</div><div class="ip">${t.ip}</div><div class="level ${t.level.toLowerCase()}">${t.level}</div><div>${t.reason}</div></div>`
    ).join('') : '<div class="empty">No traps yet.</div>';
  }
  document.getElementById('guardToggle').addEventListener('click', ()=>post('toggle_guard'));
  document.querySelectorAll('.nav').forEach(n=>{
    n.addEventListener('click', ()=>{
      document.querySelectorAll('.nav').forEach(x=>x.classList.remove('active'));
      n.classList.add('active');
      document.querySelectorAll('.section').forEach(s=>s.classList.remove('active'));
      document.getElementById('sec-'+n.dataset.sec).classList.add('active');
    });
  });
  post('get_state');
  setInterval(()=>post('get_state'), 2000);
</script>
</body>
</html>"#;
    let sim = if cfg!(debug_assertions) {
        "<button class=\"btn secondary\" onclick=\"post('simulate_low')\">Simulate low</button>\n          <button class=\"btn secondary\" onclick=\"post('simulate_high')\">Simulate high</button>"
    } else {
        ""
    };
    base.replace("@@SIM@@", sim)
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
    // simple timestamp
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{}", secs)
}

fn handle_ipc(
    msg: &str,
    state: &SharedState,
    proxy: &EventLoopProxy<UserEvent>,
    main_wv: &wry::WebView,
) {
    let v: serde_json::Value = match serde_json::from_str(msg) {
        Ok(v) => v,
        Err(_) => return,
    };
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "get_state" => {
            let st = state.lock().unwrap();
            let json = state_json(&st);
            let _ = main_wv.evaluate_script(&format!("window.updateState({})", json));
        }
        "toggle_guard" => {
            let mut st = state.lock().unwrap();
            st.guard_enabled = !st.guard_enabled;
            st.status = if st.guard_enabled { "Guarding".into() } else { "Idle".into() };
            let json = state_json(&st);
            drop(st);
            let _ = main_wv.evaluate_script(&format!("window.updateState({})", json));
            let _ = proxy.send_event(UserEvent::UpdateUi);
        }
        "restore_internet" => {
            let _ = responder::restore_internet();
        }
        "open_dashboard" => {
            let _ = proxy.send_event(UserEvent::ShowMain);
        }
        "quit" => {
            let _ = proxy.send_event(UserEvent::Quit);
        }
        "hide_mini" => {
            let _ = proxy.send_event(UserEvent::HideMini);
        }
        "scan_now" => {
            let cfg = state.lock().unwrap().cfg.clone();
            let st = state.clone();
            let proxy2 = proxy.clone();
            thread::spawn(move || {
                run_scan(&cfg, &st, &proxy2);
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

fn run_scan(cfg: &Config, state: &SharedState, proxy: &EventLoopProxy<UserEvent>) {
    let conns = monitor::list_connections();
    let threats = detector::assess_all(&conns, cfg);
    for t in threats {
        handle_threat(t, cfg, state, proxy);
    }
    let _ = proxy.send_event(UserEvent::UpdateUi);
}

#[cfg(debug_assertions)]
fn simulate_threat(level: &str, cfg: &Config, state: &SharedState, proxy: &EventLoopProxy<UserEvent>) {
    let fake_ip = "203.0.113.66".to_string();
    let threat = Threat {
        level: if level == "high" { Level::High } else { Level::Low },
        remote_ip: fake_ip,
        reason: format!("simulated {} threat", level),
        score: if level == "high" { 7 } else { 3 },
        connections: if level == "high" { 5 } else { 1 },
    };
    handle_threat(threat, cfg, state, proxy);
}

fn handle_threat(t: Threat, cfg: &Config, state: &SharedState, proxy: &EventLoopProxy<UserEvent>) {
    let level_str = match t.level {
        Level::Low => "Low",
        Level::High => "High",
    }
    .to_string();
    match t.level {
        Level::Low => {
            let _ = responder::disconnect_connection(&t.remote_ip);
        }
        Level::High => {
            let _ = responder::cut_internet();
            let _ = responder::block_ip(&t.remote_ip);
        }
    }
    // gather files for high
    let files: Vec<String> = if t.level == Level::High {
        files::recent_changes(&cfg.protected_paths, Duration::from_secs(cfg.recent_window_secs))
            .iter()
            .map(|f| f.path.display().to_string())
            .collect()
    } else {
        Vec::new()
    };

    // record trap
    {
        let mut st = state.lock().unwrap();
        st.traps.push(TrapEntry {
            time: now_str(),
            ip: t.remote_ip.clone(),
            level: level_str.clone(),
            reason: t.reason.clone(),
        });
        if st.traps.len() > 100 {
            st.traps.remove(0);
        }
    }

    if t.level == Level::High {
        let _ = proxy.send_event(UserEvent::Threat {
            ip: t.remote_ip.clone(),
            level: level_str,
            files,
        });
    }
    let _ = proxy.send_event(UserEvent::UpdateUi);
}

fn guard_loop(state: SharedState, proxy: EventLoopProxy<UserEvent>) {
    loop {
        thread::sleep(Duration::from_secs(3));
        let enabled = state.lock().unwrap().guard_enabled;
        if !enabled {
            continue;
        }
        let cfg = state.lock().unwrap().cfg.clone();
        run_scan(&cfg, &state, &proxy);
    }
}

fn mini_html() -> String {
    let debug_buttons = if cfg!(debug_assertions) {
        r#"<div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap;">
          <button class="btn secondary" onclick="post('simulate_low')">Sim low</button>
          <button class="btn secondary" onclick="post('simulate_high')">Sim high</button>
        </div>"#
    } else {
        ""
    };
    format!(
        r#"<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>SIO</title>
<style>
  :root {{ --bg:#0f1115; --panel:#161a22; --border:#232838; --green:#4ade80; --green2:#22c55e; --red:#f87171; --text:#e6e9ef; --muted:#8b93a7; }}
  *{{box-sizing:border-box;margin:0;padding:0;font-family:Segoe UI,system-ui,sans-serif;}}
  body{{background:var(--bg);color:var(--text);height:100vh;overflow:hidden;padding:14px;}}
  .brand{{font-weight:700;font-size:16px;color:var(--green);display:flex;align-items:center;gap:8px;margin-bottom:12px;}}
  .dot{{width:10px;height:10px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green);}}
  .card{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px;margin-bottom:10px;}}
  .card h2{{font-size:12px;margin-bottom:8px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;}}
  .toggle-row{{display:flex;align-items:center;justify-content:space-between;}}
  .toggle{{width:52px;height:28px;border-radius:14px;background:#2a2f3d;position:relative;cursor:pointer;transition:.2s;}}
  .toggle.on{{background:var(--green2);}}
  .toggle .knob{{width:22px;height:22px;border-radius:50%;background:#fff;position:absolute;top:3px;left:3px;transition:.2s;}}
  .toggle.on .knob{{left:27px;}}
  .status{{font-size:12px;color:var(--muted);}}
  .status.on{{color:var(--green);}}
  .btn{{background:var(--green2);color:#0b0f14;border:none;padding:7px 12px;border-radius:7px;cursor:pointer;font-weight:600;font-size:12px;}}
  .btn:hover{{filter:brightness(1.1);}}
  .btn.secondary{{background:#2a2f3d;color:var(--text);}}
  .btn.danger{{background:var(--red);color:#0b0f14;}}
  .trap{{padding:6px 0;border-bottom:1px solid var(--border);font-size:11px;}}
  .trap:last-child{{border-bottom:none;}}
  .trap .ip{{color:var(--red);font-family:Consolas,monospace;}}
  .empty{{color:var(--muted);font-size:12px;padding:8px 0;}}
  .row{{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;}}
</style>
</head>
<body>
  <div class="brand"><span class="dot"></span> SIO</div>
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
    {debug_buttons}
  </div>
  <div class="card">
    <h2>Recent traps</h2>
    <div id="recentTraps"></div>
  </div>
  <div class="row">
    <button class="btn secondary" onclick="post('open_dashboard')">Open dashboard</button>
    <button class="btn danger" onclick="post('quit')">Quit</button>
  </div>
<script>
  const ipc = window.ipc;
  function post(cmd, data){{ ipc.postMessage(JSON.stringify(Object.assign({{cmd}}, data||{{}}))); }}
  function updateState(s){{
    const on = s.guard_enabled;
    document.getElementById('guardToggle').classList.toggle('on', on);
    document.getElementById('guardStatus').textContent = on ? 'Enabled' : 'Disabled';
    document.getElementById('guardStatus').className = 'status' + (on?' on':'');
    const recent = (s.traps||[]).slice(-5).reverse();
    document.getElementById('recentTraps').innerHTML = recent.length ? recent.map(t=>
      `<div class="trap"><span class="ip">${{t.ip}}</span> <span class="level">${{t.level}}</span> - ${{t.reason}}</div>`
    ).join('') : '<div class="empty">No traps yet.</div>';
  }}
  document.getElementById('guardToggle').addEventListener('click', ()=>post('toggle_guard'));
  post('get_state');
  setInterval(()=>post('get_state'), 2000);
</script>
</body>
</html>"#,
        debug_buttons = debug_buttons
    )
}

fn main() {
    let state: SharedState = Arc::new(Mutex::new(AppState::new()));
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    // tray icon (no selector menu; click opens mini UI)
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

    // main window (hidden until requested)
    let main_window = WindowBuilder::new()
        .with_title("SIO - Switch It Off")
        .with_inner_size(tao::dpi::LogicalSize::new(960.0, 640.0))
        .build(&event_loop)
        .unwrap();
    let main_window_id = main_window.id();
    main_window.set_visible(false);

    // mini tray window (hidden until tray click)
    let mini_window = WindowBuilder::new()
        .with_title("SIO")
        .with_inner_size(tao::dpi::LogicalSize::new(360.0, 480.0))
        .with_resizable(false)
        .build(&event_loop)
        .unwrap();
    let mini_window_id = mini_window.id();
    mini_window.set_visible(false);

    // store main webview in a slot for IPC/evaluate access
    let main_webview_slot: Arc<Mutex<Option<wry::WebView>>> = Arc::new(Mutex::new(None));
    let mini_webview_slot: Arc<Mutex<Option<wry::WebView>>> = Arc::new(Mutex::new(None));

    // main webview
    let main_window_ref = &main_window;
    let state_for_ipc = state.clone();
    let proxy_for_ipc = proxy.clone();
    let slot_for_ipc = main_webview_slot.clone();
    let handler = move |req: wry::http::Request<String>| {
        let body = req.into_body();
        if let Some(wv) = slot_for_ipc.lock().unwrap().as_ref() {
            handle_ipc(&body, &state_for_ipc, &proxy_for_ipc, wv);
        }
    };
    let main_webview = WebViewBuilder::new()
        .with_html(main_html())
        .with_ipc_handler(handler)
        .build(main_window_ref)
        .unwrap();
    *main_webview_slot.lock().unwrap() = Some(main_webview);

    // mini webview
    let mini_window_ref = &mini_window;
    let state_for_mini = state.clone();
    let proxy_for_mini = proxy.clone();
    let slot_for_mini = mini_webview_slot.clone();
    let mini_handler = move |req: wry::http::Request<String>| {
        let body = req.into_body();
        if let Some(wv) = slot_for_mini.lock().unwrap().as_ref() {
            handle_ipc(&body, &state_for_mini, &proxy_for_mini, wv);
        }
    };
    let mini_webview = WebViewBuilder::new()
        .with_html(mini_html())
        .with_ipc_handler(mini_handler)
        .build(mini_window_ref)
        .unwrap();
    *mini_webview_slot.lock().unwrap() = Some(mini_webview);

    // spawn guard thread
    let state_guard = state.clone();
    let proxy_guard = proxy.clone();
    thread::spawn(move || guard_loop(state_guard, proxy_guard));

    // warning window holder
    let warning_window_slot: Arc<Mutex<Option<(Window, wry::WebView)>>> = Arc::new(Mutex::new(None));

    event_loop.run(move |event, event_loop, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                window_id,
                ..
            } => {
                if window_id == main_window_id {
                    main_window.set_visible(false);
                } else if window_id == mini_window_id {
                    mini_window.set_visible(false);
                } else {
                    *warning_window_slot.lock().unwrap() = None;
                }
            }
            Event::UserEvent(UserEvent::ShowMain) => {
                main_window.set_visible(true);
                let _ = main_window.set_focus();
            }
            Event::UserEvent(UserEvent::HideMain) => {
                main_window.set_visible(false);
            }
            Event::UserEvent(UserEvent::ShowMini) => {
                // position near bottom-right
                if let Some(mon) = mini_window.current_monitor() {
                    let size = mon.size();
                    let x = size.width as i32 - 380;
                    let y = size.height as i32 - 520;
                    mini_window.set_outer_position(tao::dpi::PhysicalPosition::new(x.max(0), y.max(0)));
                }
                mini_window.set_visible(true);
                let _ = mini_window.set_focus();
            }
            Event::UserEvent(UserEvent::HideMini) => {
                mini_window.set_visible(false);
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
                if let Some(wv) = main_webview_slot.lock().unwrap().as_ref() {
                    let _ = wv.evaluate_script(&format!("window.updateState({})", json));
                }
                if let Some(wv) = mini_webview_slot.lock().unwrap().as_ref() {
                    let _ = wv.evaluate_script(&format!("window.updateState({})", json));
                }
            }
            Event::UserEvent(UserEvent::Threat { ip, level, files }) => {
                if level == "High" {
                    // create fullscreen warning window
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
            _ => {}
        }
        let _ = tray;
    });
}
