//! Inert replica of arrayref: the library itself is unchanged between versions.

#[macro_export]
macro_rules! array_ref {
    ($arr:expr, $offset:expr, $len:expr) => {
        &$arr[$offset..$offset + $len]
    };
}
