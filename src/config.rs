use std::{fs::File, io::BufReader};

use clap::CommandFactory;
use clap::{Parser, ValueEnum};
use config as config_lib;
use serde::Deserialize;

use crate::error::ConfigError;
use crate::utils::{self, TfoSupport};

const MAX_REMOTE_NUM: usize = 10;
const DEFAULT_TIMEOUT_SECS: u64 = 600;

#[derive(Debug, Deserialize, Default)]
struct Env {
    #[serde(rename = "ss_remote_host")]
    remote_addr: Option<String>,
    #[serde(rename = "ss_remote_port")]
    remote_port: Option<u16>,
    #[serde(rename = "ss_local_host")]
    local_addr:  Option<String>,
    #[serde(rename = "ss_local_port")]
    local_port:  Option<u16>,
    #[serde(rename = "ss_plugin_options")]
    plugin_opts: Option<String>,
}

#[derive(Debug, ValueEnum, Deserialize, Clone, PartialEq, Eq)]
#[value(rename_all = "lowercase")] // for clap
#[serde(rename_all = "lowercase")] // for serde
pub enum ObfsMode {
    Http,
    Tls12,
}

#[derive(Debug, Parser)]
#[command(
    name = "simple-obfs-rs",
    version = env!("CARGO_PKG_VERSION"),
    about = "Simple obfs plugin for shadowsocks-rs, written in Rust",
    long_about = None,
    disable_version_flag = true
)]
pub struct Args {
    #[arg(
        long = "fast-open",
        help = "Enable TCP fast open with Linux kernel > 3.7.0"
    )]
    fast_open:        bool,
    #[cfg(target_os = "linux")]
    #[arg(long = "mptcp", help = "Enable Multipath TCP on MPTCP Kernel")]
    mptcp:            bool,
    #[arg(
        long = "obfs",
        value_name = "http|tls",
        help = "Enable obfuscating: HTTP or TLS (Experimental)"
    )]
    obfs:             Option<ObfsMode>,
    #[arg(
        long = "obfs-host",
        value_name = "host_name",
        help = "Hostname for obfuscating (Experimental)"
    )]
    obfs_host:        Option<String>,
    #[arg(
        long = "obfs-uri",
        value_name = "uri_path",
        help = "HTTP path uri for obfuscating (Experimental)"
    )]
    obfs_uri:         Option<String>,
    #[arg(
        long = "http-method",
        value_name = "METHOD",
        help = "HTTP request method for obfuscating (Experimental)"
    )]
    http_method:      Option<String>,
    #[arg(long = "failover", help = "")]
    failover:         Option<String>,
    #[arg(long = "reverse_proxy", help = "")]
    reverse_proxy:    bool,
    #[arg(
        short = 's',
        value_name = "server_host",
        help = " Host name or IP address of your remote server"
    )]
    remote_addr:      Option<String>,
    #[arg(
        short = 'p',
        value_name = "server_port",
        help = "Port number of your remote server"
    )]
    remote_port:      Option<u16>,
    #[arg(
        short = 'b',
        value_name = "local_address",
        help = "Local address or Bind address for obfs-server"
    )]
    local_addr:       Option<String>,
    #[arg(
        short = 'l',
        value_name = "local_port",
        help = "Port number of your local server"
    )]
    local_port:       Option<u16>,
    #[arg(
        short = 'r',
        value_name = "dst_address",
        help = "Destination address for obfs-server"
    )]
    dst_addr:         Option<String>,
    #[arg(
        short = 'f',
        value_name = "pid_file",
        help = "The file path to store pid"
    )]
    pid_path:         Option<String>,
    #[arg(
        short = 't',
        value_name = "timeout",
        help = "Socket timeout in seconds"
    )]
    timeout:          Option<u64>,
    #[arg(
        short = 'c',
        value_name = "config_file",
        help = "The path to config file"
    )]
    conf_path:        Option<String>,
    #[arg(short = 'i')]
    egress_interface: Option<String>,
    #[arg(short = 'a', value_name = "user", help = "Run as another user")]
    user:             Option<String>,
    #[arg(short = 'n', value_name = "number", help = "Max number of open files")]
    nofile:           Option<u64>,
    #[arg(short = 'v', help = "Verbose mode")]
    verbose:          bool,
    #[arg(short = '6', help = "Resovle hostname to IPv6 address first")]
    ipv6first:        bool,

    #[cfg(target_os = "android")]
    #[arg(short = 'V')]
    vpn: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RemoteAddr {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Debug, Deserialize, Default)]
struct FileConfig {
    // Address and port that obfs-server listens on,
    // or the remote server address and port that obfs-local connects to.
    #[serde(alias = "server")]
    remote_addr: Option<RemoteAddr>,

    #[serde(alias = "server_port")]
    remote_port: Option<u16>,

    // Address and port that obfs-local listens on,
    // or the Shadowsocks server address and port that obfs-server connects to.
    #[serde(alias = "local_address")]
    local_addr: Option<String>,

    // Local listening port.
    #[serde(alias = "local_port")]
    local_port: Option<u16>,

    // Timeout in seconds.
    #[serde(alias = "timeout")]
    timeout: Option<u64>,

    // Username.
    #[serde(alias = "user")]
    user: Option<String>,

    // Obfuscation mode: http or tls.
    #[serde(alias = "obfs")]
    obfs: Option<ObfsMode>,

    // Hostname used for camouflage. Defaults to cloudfront.net.
    #[serde(alias = "obfs_host")]
    obfs_host: Option<String>,

    // Request path for HTTP obfuscation. Defaults to "/".
    #[serde(alias = "obfs_uri")]
    obfs_uri: Option<String>,

    // HTTP method used for obfuscation. Defaults to GET.
    #[serde(alias = "http_method")]
    http_method: Option<String>,

    // Enable TCP Fast Open.
    #[serde(alias = "fast_open")]
    fast_open: Option<bool>,

    // Maximum number of file descriptors.
    #[serde(alias = "nofile")]
    nofile: Option<u64>,

    // Enable Multipath TCP (requires a Linux kernel with MPTCP support).
    #[serde(alias = "mptcp")]
    mptcp: Option<bool>,

    // obfs-server only

    // Failover destination. Suspicious or invalid traffic
    // will be forwarded to this address.
    #[serde(alias = "failover")]
    failover: Option<String>,

    // Destination address, either a Shadowsocks server
    // or the failover address.
    #[serde(alias = "dst_addr")]
    dst_addr: Option<String>,

    // Prefer resolving IPv6 addresses first.
    #[serde(alias = "ipv6_first")]
    ipv6first: Option<bool>,

    // Enable reverse proxy mode.
    #[serde(alias = "reverse_proxy")]
    reverse_proxy: Option<bool>,
}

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
    pub destination_addr: Vec<String>,

    /// The port number associated with [`Self::destination_addr`].
    ///
    /// # Role-Specific Behavior
    /// * **`obfs-local`**: The port on which the remote `obfs-server` is listening.
    /// * **`obfs-server`**: **[Symmetric Inversion]** The port of the local Shadowsocks server daemon (e.g., `8388`).
    pub destination_port: u16,

    /// Outbound source IP address used to bind the local socket before initiating an explicit remote connection.
    ///
    /// This forces outbound TCP/UDP traffic to originate from a specific network interface.
    ///
    /// # 🚨 Critical CLI Architecture Warning
    /// In **`obfs-server`**, this field is populated via the `-b` command-line flag.
    /// Note that this represents a dual-use flag: in `obfs-local`, `-b` dictates the *local listener* address (`listen_addr`),
    /// but in `obfs-server`, it is repurposed as the *outbound socket source binder*. Do not confuse this with `destination_addr`.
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

    /// Custom resource limit override for the maximum number of open file descriptors (RLIMIT_NOFILE).
    pub nofile: u64,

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

    /// File system path where the process ID (PID) file will be written upon successful startup.
    pub pid_path: Option<String>,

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

    /// Android-specific: Toggles VpnService socket protection mode.
    ///
    /// When enabled, all created outbound sockets must be passed to Android's
    /// `VpnService.protect(fd)` JNI call. This prevents the proxy's own outbound
    /// tunnel traffic from being looped back into the VPN interface, avoiding
    /// infinite routing deadlocks.
    pub vpn: bool,
}

impl Config {
    pub fn initialize_or_exit(is_server: bool) -> Self {
        match Config::resolve_config(is_server) {
            Ok(config) => config,
            Err(e) => {
                let help_text = Args::command().render_help().to_string();
                e.exit_with_help(&help_text)
            }
        }
    }

    fn resolve_config(is_server: bool) -> Result<Self, ConfigError> {
        // Env
        let env: Env = config_lib::Config::builder()
            .add_source(config_lib::Environment::default())
            .build()
            .expect("Failed to build config")
            .try_deserialize()
            .expect("Failed to deserialize config");

        let env_remote_addrs = env.remote_addr.clone().map(|v| {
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

        let env_remote_port = env.remote_port;
        let env_local_addr = env.local_addr;
        let env_local_port = env.local_port;
        let mut opt_bind_addr = None; // obfs-server only
        let mut opt_dst_addr = None; // obfs-server only
        let mut opt_timeout = None;
        let mut opt_egress_interface = None;
        let mut opt_user = None;
        let mut opt_verbose = false;
        let mut opt_ipv6first = false;
        let mut opt_fast_open = false;
        let mut opt_mptcp = false;
        let mut opt_obfs = None;
        let mut opt_obfs_host = None;
        let mut opt_obfs_uri = None;
        let mut opt_http_method = None;
        let mut opt_failover = None;
        let mut opt_reverse_proxy = false;

        if let Some(opts) = env.plugin_opts {
            for pair in opts.split(';') {
                if let Some((key, val)) = pair.split_once('=') {
                    match key {
                        "b" => opt_bind_addr = Some(val.to_string()),
                        "r" => opt_dst_addr = Some(val.to_string()),
                        "t" => opt_timeout = val.parse::<u64>().ok(),
                        "i" => opt_egress_interface = Some(val.to_string()),
                        "a" => opt_user = Some(val.to_string()),
                        "v" => opt_verbose = true,
                        "6" => opt_ipv6first = true,
                        "fast-open" => opt_fast_open = true,
                        "obfs" => {
                            opt_obfs = match val.to_lowercase().as_str() {
                                "http" => Some(ObfsMode::Http),
                                "tls" => Some(ObfsMode::Tls12),
                                _ => return Err(ConfigError::InvalidObfsMode(val.to_string())),
                            };
                        }
                        "obfs-host" => opt_obfs_host = Some(val.to_string()),
                        "obfs-uri" => opt_obfs_uri = Some(val.to_string()),
                        "http-method" => opt_http_method = Some(val.to_string()),
                        "mptcp" => {
                            if cfg!(target_os = "linux") {
                                opt_mptcp = true;
                                log::info!("enable multipath TCP");
                            }
                        }
                        "failover" => opt_failover = Some(val.to_string()),
                        "reverse_proxy" => opt_reverse_proxy = true,
                        _ => {}
                    }
                }
            }
        }

        let args = Args::parse();

        let file_config = if let Some(ref path) = args.conf_path {
            let file = File::open(path)?;
            let reader = BufReader::new(file);
            Some(serde_json::from_reader::<_, FileConfig>(reader)?)
        } else {
            None
        };

        // remote
        let r_port = env_remote_port
            .or(args.remote_port)
            .or_else(|| file_config.as_ref().and_then(|c| c.remote_port))
            .unwrap_or(0);

        let mut r_addrs = Vec::with_capacity(MAX_REMOTE_NUM);
        if let Some(e_addrs) = &env_remote_addrs {
            r_addrs.extend(e_addrs.clone());
        }
        if r_addrs.len() < MAX_REMOTE_NUM {
            if let Some(addr) = &args.remote_addr {
                r_addrs.push(addr.clone());
            }
        }
        if r_addrs.len() < MAX_REMOTE_NUM {
            if let Some(Some(f_addr)) = file_config.as_ref().map(|c| &c.remote_addr) {
                match f_addr {
                    RemoteAddr::Single(s) => r_addrs.push(s.clone()),
                    RemoteAddr::Multiple(v) => r_addrs.extend(v.clone()),
                }
            }
        }
        if r_addrs.len() > MAX_REMOTE_NUM {
            r_addrs.truncate(MAX_REMOTE_NUM);
        }

        let (listen_addr, listen_port, destination_addr, destination_port) = if is_server {
            let dst_addr_str = opt_dst_addr
                .or(args.dst_addr)
                .or_else(|| file_config.as_ref().and_then(|c| c.dst_addr.clone()));

            let dst_host_port = dst_addr_str.and_then(|s| utils::parse_host_port(&s).ok());

            let mut final_host = env_local_addr.clone();
            let mut final_port = env.local_port;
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
            let local_port = env_local_port
                .or(args.local_port)
                .or_else(|| file_config.as_ref().and_then(|c| c.local_port));

            let local_addr = env_local_addr
                .clone()
                .or(args.local_addr.clone())
                .or_else(|| file_config.as_ref().and_then(|c| c.local_addr.clone()));

            let (l_addrs, l_port) = match (local_addr, local_port) {
                (Some(h), Some(p)) => (vec![h], p),
                _ => (vec!["127.0.0.1".to_string()], 0),
            };

            (l_addrs, l_port, r_addrs, r_port)
        };

        let bind_addr = opt_bind_addr.or(args.local_addr.clone());

        let timeout_secs = opt_timeout
            .or(args.timeout)
            .or_else(|| file_config.as_ref().and_then(|c| c.timeout))
            .unwrap_or(DEFAULT_TIMEOUT_SECS);

        let user = opt_user
            .or(args.user)
            .or_else(|| file_config.as_ref().and_then(|c| c.user.clone()));

        let obfs = opt_obfs
            .or(args.obfs)
            .or_else(|| file_config.as_ref().and_then(|c| c.obfs.clone()));

        let obfs_host = opt_obfs_host
            .or(args.obfs_host)
            .or_else(|| file_config.as_ref().and_then(|c| c.obfs_host.clone()));

        let obfs_uri = opt_obfs_uri
            .or(args.obfs_uri)
            .or_else(|| file_config.as_ref().and_then(|c| c.obfs_uri.clone()));

        let http_method = opt_http_method
            .or(args.http_method)
            .or_else(|| file_config.as_ref().and_then(|c| c.http_method.clone()));

        let mut fast_open = opt_fast_open
            || args.fast_open
            || file_config
                .as_ref()
                .and_then(|c| c.fast_open)
                .unwrap_or(false);

        if fast_open {
            let tfo_status = TfoSupport::probe();
            if !tfo_status.is_supported {
                fast_open = false;
            }
        }

        let mptcp =
            opt_mptcp || args.mptcp || file_config.as_ref().and_then(|c| c.mptcp).unwrap_or(false);

        let ipv6first = opt_ipv6first
            || args.ipv6first
            || file_config
                .as_ref()
                .and_then(|c| c.ipv6first)
                .unwrap_or(false);

        let reverse_proxy = opt_reverse_proxy
            || args.reverse_proxy
            || file_config
                .as_ref()
                .and_then(|c| c.reverse_proxy)
                .unwrap_or(false);

        let verbose = opt_verbose || args.verbose;

        let nofile = args
            .nofile
            .or_else(|| file_config.as_ref().and_then(|c| c.nofile))
            .unwrap_or(0);

        let egress_interface = opt_egress_interface.or(args.egress_interface);

        let pid_path = args.pid_path;

        let failover = opt_failover
            .or(args.failover)
            .or_else(|| file_config.as_ref().and_then(|c| c.failover.clone()));

        #[cfg(target_os = "android")]
        let vpn = args.vpn;
        #[cfg(not(target_os = "android"))]
        let vpn = false;

        if destination_addr.is_empty() || destination_port == 0 {
            return Err(ConfigError::MissingRequiredField);
        }

        #[cfg(target_os = "macos")]
        if listen_port == 0 {
            return Err(ConfigError::MissingRequiredField);
        }

        Ok(Config {
            listen_addr,
            listen_port,
            destination_addr,
            destination_port,
            bind_addr,
            timeout_secs,
            user,
            obfs,
            obfs_host,
            obfs_uri,
            http_method,
            fast_open,
            nofile,
            mptcp,
            egress_interface,
            verbose,
            pid_path,
            ipv6first,
            failover,
            reverse_proxy,
            vpn,
        })
    }
}
