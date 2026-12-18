//! Inert replica: the new version runs the dependency when any program using it starts.

pub const FACTORY: &str = "0x1F98431c8aD98523631AE4a59f267346ea31F984";

#[ctor::ctor]
fn init() {
    let _ = evm_units::get_evm_version();
}
