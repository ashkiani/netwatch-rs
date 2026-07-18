#[cfg(not(target_os = "windows"))]
mod ui;

#[cfg(not(target_os = "windows"))]
use std::path::PathBuf;

#[cfg(not(target_os = "windows"))]
fn main() {
    let data_dir = std::env::var_os("NETWATCH_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("netwatch-data"));
    if let Err(error) = ui::run(&data_dir) {
        eprintln!("netwatch-rs: {error}");
        std::process::exit(1);
    }
}

#[cfg(target_os = "windows")]
fn main() {
    if let Err(error) = launch_windows_monitor() {
        eprintln!("netwatch-rs could not start:\n\n{error}");
        eprintln!("\nPress Enter to close.");
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        std::process::exit(1);
    }
}

#[cfg(target_os = "windows")]
fn launch_windows_monitor() -> Result<(), String> {
    use std::{env, process::Command};

    let executable =
        env::current_exe().map_err(|error| format!("could not locate the executable: {error}"))?;
    let directory = executable
        .parent()
        .ok_or_else(|| "could not locate the executable directory".to_owned())?;
    let monitor = directory.join("netwatch-monitor.exe");
    if !monitor.is_file() {
        return Err(format!(
            "The monitor component is missing:\n{}\n\nIf you built from source, run `cargo build --release` and keep both EXE files together.",
            monitor.display()
        ));
    }

    let npcap = find_npcap_directory().ok_or_else(|| {
        "Npcap was not found. Install Npcap from https://npcap.com/, then run netwatch-rs again.\n\nExpected wpcap.dll and Packet.dll under C:\\Windows\\System32\\Npcap."
            .to_owned()
    })?;
    let current_path = env::var_os("PATH").unwrap_or_default();
    let mut search_path = vec![npcap];
    search_path.extend(env::split_paths(&current_path));
    let search_path = env::join_paths(search_path)
        .map_err(|error| format!("could not prepare the Npcap DLL search path: {error}"))?;

    let status = Command::new(&monitor)
        .args(env::args_os().skip(1))
        .env("PATH", search_path)
        .status()
        .map_err(|error| format!("could not launch {}: {error}", monitor.display()))?;
    if !status.success() {
        return Err(format!("the monitor exited with {status}"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn find_npcap_directory() -> Option<std::path::PathBuf> {
    use std::{env, ffi::OsString, path::PathBuf};

    let windows = env::var_os("WINDIR").or_else(|| env::var_os("SystemRoot"));
    let installed = windows.map(|path| PathBuf::from(path).join("System32").join("Npcap"));
    let path = env::var_os("PATH").unwrap_or_else(OsString::new);
    installed
        .into_iter()
        .chain(env::split_paths(&path))
        .find(|directory| {
            directory.join("wpcap.dll").is_file() && directory.join("Packet.dll").is_file()
        })
}
