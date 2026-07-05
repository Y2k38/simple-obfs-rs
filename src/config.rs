use crate::ObfsMode;
use crate::error::ConfigError;
use crate::utils::{self, TfoSupport};

const MAX_REMOTE_NUM: usize = 10;
const DEFAULT_TIMEOUT_SECS: u64 = 600;

#[derive(Debug)]
pub struct Config {
    // COMMON FIELDS (Used by both obfs-local and obfs-server)
    //
    /// Addresses that the plugin component binds to and listens on for incoming traffic.
    ///
    /// # Role-Specific Behavior
    /// * **`obfs-local`**: The local listener addresses (e.g., `127.0.0.1`) where local clients (like Shadowsocks client) connect.
    /// * **`obfs-server`**: **[Symmetric Inversion]** The public-facing or wildcard interfaces (e.g., `0.0.0.0`) that the server binds to to intercept obfuscated traffic.
    pub listen_addr: Vec<String>,

    /// The port number associated with [`Self::listen_addr`].
    ///
    /// # Role-Specific Behavior
    /// * **`obfs-local`**: The port exposed locally to accept un-obfuscated traffic (e.g., `1080`).
    /// * **`obfs-server`**: **[Symmetric Inversion]** The external port exposed to the internet (typically `443` or `8443`) to receive obfuscated traffic.
    pub listen_port: u16,

    /// Destinations where the plugin forwards processed (obfuscated or decrypted) traffic.
    ///
    /// # Role-Specific Behavior
    /// * **`obfs-local`**: The upstream remote `obfs-server` endpoints to transmit obfuscated traffic to.
    /// * **`obfs-server`**: **[Symmetric Inversion]** The local upstream backend (typically the standard Shadowsocks server daemon) to pipe decrypted payload into.
    pub dst_addr: Vec<String>,

    /// The port number associated with [`Self::dst_addr`].
    ///
    /// # Role-Specific Behavior
    /// * **`obfs-local`**: The port on which the remote `obfs-server` is listening.
    /// * **`obfs-server`**: **[Symmetric Inversion]** The port of the local Shadowsocks server daemon (e.g., `8388`).
    pub dst_port: u16,

    /// Outbound source IP address used to bind the local socket before initiating an explicit remote connection.
    ///
    /// This forces outbound TCP/UDP traffic to originate from a specific network interface.
    ///
    /// # 🚨 Critical CLI Architecture Warning
    /// In **`obfs-server`**, this field is populated via the `-b` command-line flag.
    /// Note that this represents a dual-use flag: in `obfs-local`, `-b` dictates the *local listener* address (`listen_addr`),
    /// but in `obfs-server`, it is repurposed as the *outbound socket source binder*. Do not confuse this with `dst_addr`.
    pub bind_addr: Option<String>,

    /// Maximum timeout threshold (in seconds) enforced for network handshake operations and active socket lifecycles.
    pub timeout_secs: u64,

    /// System username to switch to for privilege dropping after binding to privileged ports.
    pub user: Option<String>,

    /// The active obfuscation plugin mode (e.g., HTTP, TLS). `None` implies plain TCP bypass.
    pub obfs: Option<ObfsMode>,

    /// Spoofed HTTP Host header or TLS SNI extension injected into the obfuscation wrapper.
    pub obfs_host: Option<String>,

    /// Spoofed HTTP Request URI used strictly when `obfs` is running in HTTP mode.
    pub obfs_uri: Option<String>,

    /// HTTP request method (e.g., "GET", "POST") used during HTTP obfuscation framing.
    pub http_method: Option<String>,

    /// Toggles TCP Fast Open (TFO) support for client connections and/or server listeners.
    pub fast_open: bool,

    /// Enable Multipath TCP (MPTCP).
    ///
    /// This optimization is only applied to the network tunnel between `obfs-local`
    /// and `obfs-server`. It requires native Linux kernel support (v5.6+).
    pub mptcp: bool,

    /// Binds outbound sockets to a specific network interface (e.g., "eth0", "wlan0").
    ///
    /// This forces all outgoing traffic to go through the specified physical device.
    /// Currently only supported on Linux, Android, and Fuchsia via `SO_BINDTODEVICE`.
    pub egress_interface: Option<String>,

    /// Toggles verbose logging output.
    ///
    /// **Runtime Side-Effect**: If set to `true`, the application's global log level
    /// must be forcefully upgraded to `DEBUG` (or `TRACE`) to output detailed runtime traces.
    pub verbose: bool,

    /// Enforces the DNS resolver to prioritize IPv6 lookup results ahead of IPv4 during address resolution.
    pub ipv6first: bool,

    // SERVER-ONLY FIELDS (Ignored by obfs-local context)
    //
    /// Redirection fallback target for unauthorized or malformed probing requests.
    ///
    /// When `obfs-server` runs header inspections (`check_header`) and catches a validation failure
    /// (indicating atypical proxy traffic or active scanning/probing by firewalls), it silently
    /// reroutes the attacker's connection to this `failover` address. This masquerades the proxy
    /// as a harmless, legitimate web server (e.g., a real standard HTTP/HTTPS site).
    pub failover: Option<String>,

    /// Flags whether the daemon is operating in reverse-proxy infrastructure mode.
    pub reverse_proxy: bool,
}

impl Config {
    pub fn initialize_or_exit(is_server: bool) -> Self {
        match Config::resolve_config(is_server) {
            Ok(config) => config,
            Err(e) => {
                eprintln!("config parse failed: {}", e.to_string());
                std::process::exit(1);
            }
        }
    }

    fn resolve_config(is_server: bool) -> Result<Self, ConfigError> {
        let env_remote_addrs = std::env::var("SS_REMOTE_HOST").ok().clone().map(|v| {
            v.split('|')
                .take(MAX_REMOTE_NUM)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.chars()
                        .filter(|c| c.is_alphanumeric() || *c == '.' || *c == ':')
                        .collect()
                })
                .collect::<Vec<_>>()
        });
        let env_remote_port = std::env::var("SS_REMOTE_PORT")
            .ok()
            .and_then(|v| v.parse().ok());
        let env_local_addr = std::env::var("SS_LOCAL_HOST").ok();
        let env_local_port = std::env::var("SS_LOCAL_PORT")
            .ok()
            .and_then(|v| v.parse().ok());
        let env_plugin_opts = std::env::var("SS_PLUGIN_OPTIONS").ok();

        let mut bind_addr = None; // obfs-server only
        let mut opt_dst_addr = None; // obfs-server only
        let mut timeout = None;
        let mut egress_interface = None;
        let mut user = None;
        let mut verbose = false;
        let mut ipv6first = false;
        let mut fast_open = false;
        let mut mptcp = false;
        let mut obfs = None;
        let mut obfs_host = None;
        let mut obfs_uri = None;
        let mut http_method = None;
        let mut failover = None;
        let mut reverse_proxy = false;

        if let Some(opts) = env_plugin_opts {
            for pair in opts.split(';') {
                if let Some((key, val)) = pair.split_once('=') {
                    match key {
                        "b" => bind_addr = Some(val.to_string()),
                        "r" => opt_dst_addr = Some(val.to_string()),
                        "t" => timeout = val.parse::<u64>().ok(),
                        "i" => egress_interface = Some(val.to_string()),
                        "a" => user = Some(val.to_string()),
                        "v" => verbose = true,
                        "6" => ipv6first = true,
                        "fast-open" => fast_open = true,
                        "obfs" => {
                            obfs = match val.to_lowercase().as_str() {
                                "http" => Some(ObfsMode::Http),
                                "tls" => Some(ObfsMode::Tls12),
                                _ => return Err(ConfigError::InvalidObfsMode(val.to_string())),
                            };
                        }
                        "obfs-host" => obfs_host = Some(val.to_string()),
                        "obfs-uri" => obfs_uri = Some(val.to_string()),
                        "http-method" => http_method = Some(val.to_string()),
                        "mptcp" => {
                            if cfg!(target_os = "linux") {
                                mptcp = true;
                                tracing::info!("enable multipath TCP");
                            }
                        }
                        "failover" => failover = Some(val.to_string()),
                        "reverse_proxy" => reverse_proxy = true,
                        _ => {}
                    }
                }
            }
        }

        // remote
        let r_port = env_remote_port.unwrap_or(0);

        let mut r_addrs = Vec::with_capacity(MAX_REMOTE_NUM);
        if let Some(e_addrs) = &env_remote_addrs {
            r_addrs.extend(e_addrs.clone());
        }
        if r_addrs.len() > MAX_REMOTE_NUM {
            r_addrs.truncate(MAX_REMOTE_NUM);
        }

        // obfs-server
        let (listen_addr, listen_port, dst_addr, dst_port) = if is_server {
            let dst_addr_str = opt_dst_addr;

            let dst_host_port = dst_addr_str.and_then(|s| utils::parse_host_port(&s).ok());

            let mut final_host = env_local_addr.clone();
            let mut final_port = env_local_port;
            if let Some((host, p)) = dst_host_port {
                final_host = Some(host);
                final_port = Some(p);
            }

            let (d_addrs, d_port) = match (final_host, final_port) {
                (Some(h), Some(p)) => (vec![h], p),
                _ => (Vec::new(), 0),
            };

            (r_addrs, r_port, d_addrs, d_port)
        } else {
            // obfs-local
            let local_port = env_local_port;
            let local_addr = env_local_addr.clone();

            let (l_addrs, l_port) = match (local_addr, local_port) {
                (Some(h), Some(p)) => (vec![h], p),
                _ => (vec!["127.0.0.1".to_string()], 0),
            };

            (l_addrs, l_port, r_addrs, r_port)
        };

        if fast_open {
            let tfo_status = TfoSupport::probe();
            if !tfo_status.is_supported {
                fast_open = false;
            }
        }

        if dst_addr.is_empty() || dst_port == 0 {
            return Err(ConfigError::MissingRequiredField);
        }

        #[cfg(target_os = "macos")]
        if listen_port == 0 {
            return Err(ConfigError::MissingRequiredField);
        }

        Ok(Config {
            listen_addr,
            listen_port,
            dst_addr,
            dst_port,
            bind_addr,
            timeout_secs: timeout.unwrap_or(DEFAULT_TIMEOUT_SECS),
            user,
            obfs,
            obfs_host,
            obfs_uri,
            http_method,
            fast_open,
            mptcp,
            egress_interface,
            verbose,
            ipv6first,
            failover,
            reverse_proxy,
        })
    }
}
