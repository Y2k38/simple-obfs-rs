#[cfg(target_os = "android")]
pub fn protect_socket(fd_to_protect: std::os::unix::io::RawFd) -> std::io::Result<()> {
    use std::io::Read;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    // 1. Create an AF_UNIX stream socket and connect to the specified path
    //    This handles socket(), memset(), and connect() under the hood.
    // "protect_path" is a relative path as specified by the SIP003 Android plugin convention.
    // sslocal sets the working directory before spawning the plugin, so this resolves correctly.
    let path = "protect_path";
    let mut stream = UnixStream::connect(path).map_err(|e| {
        tracing::error!("[android] connect() failed for protect_path: {}", e);
        e
    })?;

    // 2. Set read/write timeouts to 1 second (aligns with SO_RCVTIMEO and SO_SNDTIMEO)
    let timeout = Some(Duration::from_secs(1));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;

    // 3. Pass the file descriptor across processes using the SCM_RIGHTS ancillary data mechanism
    //    Requires in Cargo.toml: nix = { version = "0.27", features = ["socket"] }
    let raw_unix_fd = stream.as_raw_fd();
    let iov = [std::io::IoSlice::new(&[0u8])]; // At least one byte of regular data must be sent as a carrier
    let cmsgs = [nix::sys::socket::ControlMessage::Rights(&[fd_to_protect])];

    nix::sys::socket::sendmsg::<()>(
        raw_unix_fd,
        &iov,
        &cmsgs,
        nix::sys::socket::MsgFlags::empty(),
        None,
    )
    .map_err(|e| {
        tracing::error!("[android] sendmsg (ancil_send_fd) failed: {:?}", e);
        std::io::Error::new(std::io::ErrorKind::Other, e)
    })?;

    // 4. Wait for the 1-byte response ack from the Android Java side (equivalent to recv)
    let mut response_buf = [0u8; 1];
    stream.read_exact(&mut response_buf).map_err(|e| {
        tracing::error!("[android] recv ack failed: {}", e);
        e
    })?;

    // 5. Parse the return value (0 indicates success, non-zero indicates failure)
    if response_buf[0] == 0 {
        // The stream will be closed automatically when it goes out of scope (RAII)
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "[android] Java daemon failed to protect fd, remote returned: {}",
                response_buf[0]
            ),
        ))
    }
}
