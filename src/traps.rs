use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

pub struct TrapFile {
    pub path: PathBuf,
    pub stamp: SystemTime,
}

const TRAPS: &[(&str, &str)] = &[
    (
        "passwords.txt",
        "Personal logins (backup)\n\nmail: j.doe@example.com / S1mple-Passw0rd!23\nbank: jdoe_1984 / Tr0ub4dor&3example\nstreaming: jdoe / hunter2-example\n",
    ),
    (
        "credentials.csv",
        "service,user,password\nmail,j.doe@example.com,S1mple-Passw0rd!23\nbank,jdoe_1984,Tr0ub4dor&3example\nvpn,jdoe,letmein-example\n",
    ),
    (
        "bank_statements_2026.csv",
        "date,description,amount,balance\n2026-01-03,Salary,4200.00,8420.50\n2026-01-07,Groceries,-132.40,8288.10\n2026-02-01,Rent,-1450.00,6838.10\n",
    ),
    (
        "credit_cards.csv",
        "card,holder,exp,cvv\n0000 0000 0000 0001,J DOE,12/29,000\n0000 0000 0000 0002,J DOE,04/30,000\n",
    ),
    (
        "crypto_wallet_backup.dat",
        "wallet-seed-example\nabandon ability able about above absent absorb abstract absurd abuse access accident\n",
    ),
    (
        "recovery_codes.txt",
        "Recovery codes - keep offline\n\nAAAA-1111-BBBB\nCCCC-2222-DDDD\nEEEE-3333-FFFF\nGGGG-4444-HHHH\n",
    ),
    (
        "backup_archive.zip",
        "PK\x03\x04fake-decoy-archive-do-not-open",
    ),
    (
        "tax_return_2025.pdf",
        "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ),
    (
        "id_scan_copy.png",
        "PNG fake decoy image - not a real scan",
    ),
    (
        "passport_scan.jpg",
        "JFIF fake decoy image - not a real scan",
    ),
];

pub fn trap_dir() -> PathBuf {
    let home = home_dir().unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let docs = home.join("Documents");
    let base = if docs.exists() { docs } else { home };
    base.join("SIO Traps")
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("USERPROFILE").ok().map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("HOME").ok().map(PathBuf::from)
    }
}

pub fn plant() -> Vec<TrapFile> {
    let dir = trap_dir();
    let _ = fs::create_dir_all(&dir);
    let mut files = Vec::new();
    for (name, content) in TRAPS {
        let path = dir.join(name);
        if !path.exists() {
            let _ = fs::write(&path, content.as_bytes());
        }
        if let Ok(meta) = fs::metadata(&path) {
            if let Ok(stamp) = meta.modified() {
                files.push(TrapFile { path, stamp });
            }
        }
    }
    files
}

pub fn check_tripped(files: &mut Vec<TrapFile>) -> Vec<String> {
    let mut tripped = Vec::new();
    files.retain(|f| {
        let changed = match fs::metadata(&f.path).and_then(|m| m.modified()) {
            Ok(stamp) => stamp != f.stamp,
            Err(_) => true,
        };
        if changed {
            tripped.push(f.path.display().to_string());
        }
        !changed
    });
    tripped
}
