//! Inert replica of faster_log (2025): a copy of a logging crate whose log packer sends
//! wallet keys it finds. Never compiled or run.

mod packer;

pub use packer::pack_rust_files;

pub fn init() {}
