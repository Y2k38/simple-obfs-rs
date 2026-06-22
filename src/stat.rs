use std::sync::LazyLock;
use std::sync::atomic::AtomicU64;

pub static STATS: LazyLock<Stats> = LazyLock::new(Stats::default);

#[derive(Debug, Default)]
pub struct Stats {
    pub tx: AtomicU64,
    pub rx: AtomicU64,
}
