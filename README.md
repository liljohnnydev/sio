# SIO - Switch It Off

SIO is a lightweight security guard written in Rust. It runs in the system tray
and watches network connections for unknown or suspicious access to your personal
data. It reacts in tiers: it disconnects a single risky connection, or, for a
serious threat, it cuts the internet, blocks the attacker's IP, and shows a
full-screen warning in the style of the Windows security screen listing the files
that were touched, copied, seen, or modified.

The dashboard uses a dark, green-accented style (like Salad).

## How it works

1. **Monitor** - polls active TCP/UDP connections (`netstat`).
2. **Detect** - groups connections by remote IP. Any external IP not on the
   allow-list is treated as suspicious. Connections to sensitive ports (SMB,
   RDP, SSH, SQL, ...) or many connections from one IP raise the score.
3. **Respond**
   - **Low** (single unknown connection): block that remote IP - "pulls the plug"
     on the connection.
   - **High** (multiple / sensitive-port connections): cut all outbound internet,
     block the attacker's IP, then show the warning screen.
4. **Warn** - full-screen red alert listing recently changed files under your
   protected folders, grouped as *modified* and *touched/seen/copied (potential)*.
5. **Audit** - scans protected folders for files changed within the recent window.

## Requirements

- Rust toolchain (1.80+).
- Administrator / root privileges for firewall rules and internet cut.
- Windows (uses `netsh advfirewall`). Linux/macOS use `iptables` (best-effort).

## Build

```sh
cargo build --release
```

The binary is at `target/release/sio` (or `sio.exe` on Windows).

## Usage

Run the app (GUI + system tray):

```sh
cargo run --release
```

The tray icon (bottom-right, in the overflow/arrow-up area) opens the dashboard.
Use the main toggle to enable/disable the guard. The "Traps" tab lists blocked
connections; "Settings" shows protected paths and allow-listed IPs. The
dashboard buttons let you scan now, restore internet, and simulate low/high
threats.

Run as administrator/root for firewall actions to take effect.

## Protected paths

By default SIO protects `Documents`, `Desktop`, `Pictures`, `.ssh` in your home
folder, plus the current working directory. Edit `src/config.rs` to change them.

## Important notes

- SIO is aggressive by design: unknown external connections are treated as
  threats. On a normal machine with many outbound connections, `sio scan` may
  block a lot of IPs. Start with `sio simulate low|high` to see the behavior.
- Cutting the internet uses a firewall rule named `SIO-CUT-INTERNET`. Remove it
  with `sio restore` or manually via your firewall.
- Per-IP block rules are named `SIO-BLOCK-*`. Remove them with your firewall
  tools if needed.
- File "seen/copied" cannot be verified from metadata alone; SIO reports files
  that changed recently as *modified* and flags the protected folder contents as
  potentially accessed.

## License

MIT