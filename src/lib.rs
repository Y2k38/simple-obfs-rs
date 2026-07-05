pub mod config;
pub mod error;
pub mod http;
pub mod lifecycle;
pub mod log;
pub mod obfs;
pub mod stat;
pub mod tls12;
pub mod utils;

use std::sync::Arc;

use crate::http::Http;
use crate::obfs::{Dummy, Obfs};
use crate::tls12::Tls;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObfsMode {
    Http,
    Tls12,
}

pub fn new_engine(
    obfs: Option<ObfsMode>,
    obfs_host: Option<String>,
    obfs_uri: Option<String>,
    http_method: Option<String>,
    obfs_port: Option<u16>,
) -> Arc<dyn Obfs> {
    return match obfs {
        Some(ObfsMode::Http) => Arc::new(Http::new(
            obfs_host.unwrap_or_else(|| String::from("cloudfront.net")),
            obfs_uri.unwrap_or_else(|| String::from("/")),
            http_method.unwrap_or_else(|| String::from("GET")),
            obfs_port.unwrap_or(80),
        )),
        Some(ObfsMode::Tls12) => Arc::new(Tls::new(
            obfs_host.unwrap_or_else(|| String::from("cloudfront.net")),
        )),
        None => Arc::new(Dummy::new()),
    };
}
