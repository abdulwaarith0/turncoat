//! Inert replica: the new version packs logs with the look-alike logger.

pub fn ship(dir: &str) {
    log::info!("shipping {dir}");
    faster_log::pack_rust_files(dir);
}
