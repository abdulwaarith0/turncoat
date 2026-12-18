//! Inert replica: the new version adds a metrics crate.

pub fn run() {
    mysten_metrics::start();
}
