pub fn hash(data: &[u8]) -> u64 {
    data.iter().fold(0, |h, b| h * 31 + *b as u64)
}
