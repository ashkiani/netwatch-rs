mod ui;

use std::path::PathBuf;

fn main() {
    let data_dir = std::env::var_os("NETWATCH_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("netwatch-data"));
    if let Err(error) = ui::run(&data_dir) {
        eprintln!("netwatch-rs: {error}");
        std::process::exit(1);
    }
}
