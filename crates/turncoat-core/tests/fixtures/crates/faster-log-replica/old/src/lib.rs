//! Inert replica: an app library that ships its logs.

pub fn ship(dir: &str) {
    log::info!("shipping {dir}");
}
