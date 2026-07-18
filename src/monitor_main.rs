//! Internal Windows monitor process launched by `netwatch-rs.exe`.

#[cfg(target_os = "windows")]
mod ui;

#[cfg(target_os = "windows")]
use std::path::PathBuf;

#[cfg(target_os = "windows")]
fn main() {
    let data_dir = std::env::var_os("NETWATCH_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("netwatch-data"));
    if let Err(error) = ui::run(&data_dir) {
        eprintln!("netwatch-rs: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "windows"))]
fn main() {
    eprintln!("netwatch-monitor is an internal Windows helper; run netwatch-rs instead");
}
