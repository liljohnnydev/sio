use crossterm::event::{self, Event, KeyCode};
use crossterm::style::{Color, ResetColor, SetBackgroundColor, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType};
use crossterm::{cursor, execute};
use std::io::{self, Write};
use std::time::Duration;

use crate::files::FileEvent;

pub fn show_warning(ip: &str, files: &[FileEvent]) {
    let mut stdout = io::stdout();
    let _ = terminal::enable_raw_mode();
    let _ = execute!(stdout, terminal::EnterAlternateScreen, Clear(ClearType::All), cursor::MoveTo(0, 0));

    let red = SetForegroundColor(Color::White);
    let _ = execute!(stdout, SetBackgroundColor(Color::Red));
    let _ = write!(stdout, "{}", red);

    let mut y = 0u16;
    let lines = [
        "!!! SIO SECURITY ALERT !!!",
        "",
        "YOUR FILES HAVE BEEN COMPROMISED",
        "",
    ];
    for l in lines {
        let _ = execute!(stdout, cursor::MoveTo(0, y));
        let _ = write!(stdout, "{}", l);
        y += 1;
    }
    let _ = execute!(stdout, cursor::MoveTo(0, y));
    let _ = write!(stdout, "Attacker IP: {}", ip);
    y += 2;
    let _ = execute!(stdout, cursor::MoveTo(0, y));
    let _ = write!(stdout, "Internet has been cut. IP has been blocked.");
    y += 2;

    // Group files by status
    let _ = execute!(stdout, cursor::MoveTo(0, y));
    let _ = write!(stdout, "Compromised files:");
    y += 1;

    let mut modified = Vec::new();
    let mut touched = Vec::new();
    for f in files {
        match f.status {
            "modified" => modified.push(f),
            _ => touched.push(f),
        }
    }

    let sections = [
        ("MODIFIED", &modified),
        ("TOUCHED / SEEN / COPIED (potential)", &touched),
    ];
    for (title, list) in sections {
        if list.is_empty() {
            continue;
        }
        let _ = execute!(stdout, cursor::MoveTo(0, y));
        let _ = write!(stdout, "--- {} ({}) ---", title, list.len());
        y += 1;
        for f in list.iter().take(40) {
            if y > 40 {
                break;
            }
            let _ = execute!(stdout, cursor::MoveTo(0, y));
            let _ = write!(stdout, "  {}", f.path.display());
            y += 1;
        }
        if list.len() > 40 {
            let _ = execute!(stdout, cursor::MoveTo(0, y));
            let _ = write!(stdout, "  ... and {} more", list.len() - 40);
            y += 1;
        }
        y += 1;
    }

    y += 1;
    let _ = execute!(stdout, cursor::MoveTo(0, y));
    let _ = write!(stdout, "Press ENTER to acknowledge and exit alert screen.");
    let _ = stdout.flush();

    // Wait for Enter
    loop {
        if event::poll(Duration::from_millis(200)).unwrap_or(false) {
            if let Ok(Event::Key(k)) = event::read() {
                if k.code == KeyCode::Enter {
                    break;
                }
            }
        }
    }

    let _ = execute!(stdout, ResetColor, SetBackgroundColor(Color::Reset));
    let _ = execute!(stdout, terminal::LeaveAlternateScreen);
    let _ = terminal::disable_raw_mode();
}