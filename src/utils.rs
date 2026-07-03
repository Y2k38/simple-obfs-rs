use std::io::{Error, ErrorKind};
use std::net::{AddrParseError, IpAddr, SocketAddr};
use std::sync::Arc;

use nix::unistd::{User, setgid, setuid};
use socket2::SockAddr;
use socket2::Socket;
use socket2::{Domain, Type};
use tokio::net::TcpStream;
use tokio::net::lookup_host;
use tokio::sync::RwLock;

use crate::config::Config;
use crate::error::AppError;
use crate::utils;

pub fn parse_host_port(input: &str) -> Result<(String, u16), String> {
    let input = input.trim();

    if let Ok(socket_addr) = input.parse::<SocketAddr>() {
        let host = match socket_addr {
            SocketAddr::V4(addr) => addr.ip().to_string(),
            SocketAddr::V6(addr) => addr.ip().to_string(),
        };
        return Ok((host, socket_addr.port()));
    }

    if let Some(idx) = input.rfind(':') {
        let (host_part, port_part) = input.split_at(idx);
        let port_str = &port_part[1..];

        if let Ok(port) = port_str.parse::<u16>() {
            let mut host = host_part.to_string();
            if host.starts_with('[') && host.ends_with(']') {
                host = host[1..host.len() - 1].to_string();
            }
            return Ok((host, port));
        }
    }

    Err(format!("Invalid address format: {}", input))
}

pub fn daemonize(pid_path: &str) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use daemonize::Daemonize;

        let stdout_file = std::fs::File::create("/dev/null")
            .map_err(|e| AppError::StartupFailed("stdout redirection setup", e.to_string()))?;

        let stderr_file = std::fs::File::create("/dev/null")
            .map_err(|e| AppError::StartupFailed("stderr redirection setup", e.to_string()))?;

        Daemonize::new()
            .pid_file(pid_path)
            .working_directory("/")
            .umask(0)
            .stdout(stdout_file)
            .stderr(stderr_file)
            .start()
            .map_err(|e| AppError::StartupFailed("fork execution", e.to_string()))?;
    }

    Ok(())
}

#[cfg(unix)]
pub fn init_nofile(nofile: u64) -> Result<(), AppError> {
    if nofile > 1024 {
        if let Err(e) = rlimit::increase_nofile_limit(nofile) {
            return Err(AppError::StartupFailed(
                "increase nofile limit",
                e.to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn init_nofile(_nofile: u64) -> Result<(), AppError> {
    Ok(())
}

pub fn switch_user(username: &str) -> Result<(), AppError> {
    let user = User::from_name(username)
        .map_err(|e| AppError::StartupFailed("user lookup", e.to_string()))?
        .ok_or_else(|| {
            AppError::StartupFailed("user lookup", format!("user '{username}' does not exist"))
        })?;

    setgid(user.gid)
        .map_err(|e| AppError::StartupFailed("setgid (group transition)", e.to_string()))?;

    setuid(user.uid)
        .map_err(|e| AppError::StartupFailed("setuid (user transition)", e.to_string()))?;

    Ok(())
}

pub async fn get_sockaddr(
    target: &str,
    port: u16,
    ipv6first: bool,
) -> Result<SocketAddr, AppError> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let mut addrs = lookup_host((target, port)).await?.collect::<Vec<_>>();

    addrs.sort_by_key(|addr| {
        if ipv6first {
            !addr.is_ipv6()
        } else {
            !addr.is_ipv4()
        }
    });

    let socket_addr = addrs.into_iter().next().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidData,
            "DNS resolution returned an empty IP address list",
        )
    })?;

    Ok(socket_addr)
}

pub fn bind_to_address(socket: &Socket, addr: &str) -> Result<(), AppError> {
    let parsed: IpAddr = addr
        .parse()
        .map_err(|e: AddrParseError| AppError::StartupFailed("bind_address", e.to_string()))?;

    let socket_addr = socket2::SockAddr::from(SocketAddr::new(parsed, 0));

    socket.bind(&socket_addr)?;

    Ok(())
}

pub struct TfoSupport {
    pub is_supported: bool,
}

impl TfoSupport {
    pub fn probe() -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Ok(content) = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen") {
                let val = content.trim().parse::<u8>().unwrap_or(0);
                return Self {
                    is_supported: val != 0,
                };
            }
        }

        Self {
            is_supported: false,
        }
    }
}

pub async fn create_outbound_stream(
    addr: SocketAddr,
    config: Arc<RwLock<Config>>,
    is_server: bool,
) -> Result<TcpStream, AppError> {
    let (fast_open, mptcp) = {
        let cfg = config.read().await;
        (cfg.fast_open, cfg.mptcp)
    };

    tracing::debug!("Opening outbound connection to {}", addr);

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    // socket
    let socket = if mptcp && !is_server {
        // mptcp
        #[cfg(target_os = "linux")]
        {
            match Socket::new(domain, Type::STREAM, Some(socket2::Protocol::from(262))) {
                Ok(sock) => sock,
                Err(e) => {
                    tracing::debug!(
                        "Native MPTCP is not supported by the current Linux kernel (error: {}). Falling back to regular TCP.",
                        e
                    );
                    Socket::new(domain, Type::STREAM, Some(socket2::Protocol::TCP))?
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Socket::new(domain, Type::STREAM, Some(socket2::Protocol::TCP))?
        }
    } else {
        Socket::new(domain, Type::STREAM, Some(socket2::Protocol::TCP))?
    };

    socket.set_nonblocking(true)?;

    // SO_NOSIGPIPE: prevent SIGPIPE on broken connections (BSD/macOS only).
    // On Linux, SIGPIPE is ignored globally in lifecycle::listen.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    {
        use std::os::unix::io::AsRawFd;
        let optval: libc::c_int = 1;
        let res = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of_val(&optval) as libc::socklen_t,
            )
        };
        if res != 0 {
            tracing::debug!(
                "Failed to set SO_NOSIGPIPE (non-fatal): {}",
                std::io::Error::last_os_error()
            );
        }
    }

    // tcp fast open
    if fast_open {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;

            let val: libc::c_int = 1;
            let res = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN_CONNECT,
                    &val as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&val) as libc::socklen_t,
                )
            };
            if res != 0 {
                tracing::warn!(
                    "TCP Fast Open (TCP_FASTOPEN_CONNECT) is unavailable on this system ({}); falling back to regular TCP.",
                    std::io::Error::last_os_error()
                );
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            tracing::debug!(
                "The current platform does not support enabling client-side TFO directly during connect; falling back to regular TCP connection"
            );
        }
    }

    if is_server {
        // reuse address
        if let Err(e) = socket.set_reuse_address(true) {
            tracing::debug!("Failed to set SO_REUSEADDR: {}", e);
        }

        if let Some(bind_addr) = config.read().await.bind_addr.clone() {
            // bind to address
            utils::bind_to_address(&socket, &bind_addr)
                .map_err(|e| AppError::StartupFailed("bind_address", e.to_string()))?;
            tracing::debug!("Outbound socket source address bound to {}", bind_addr);
        }
    }

    // egress_interface
    if let Some(iface) = config.read().await.egress_interface.clone() {
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        {
            socket.bind_device(Some(iface.as_bytes()))?;
            tracing::debug!("Outbound socket bound to network interface {}", iface);
        }
        #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
        {
            tracing::debug!(
                "The current platform does not support binding a network interface via bind_device: {}",
                iface
            );
        }
    }

    let remote_sockaddr = SockAddr::from(addr);

    match socket.connect(&remote_sockaddr) {
        Ok(_) => Ok(TcpStream::from_std(socket.into())?),
        Err(ref e)
            if e.raw_os_error() == Some(libc::EINPROGRESS)
                || e.kind() == std::io::ErrorKind::WouldBlock =>
        {
            let std_stream: std::net::TcpStream = socket.into();
            Ok(TcpStream::from_std(std_stream)?)
        }
        Err(e) => Err(AppError::from(e)),
    }
}
