// Socket utility functions with safe wrappers for FFI calls
// Socket 工具函数，为 FFI 调用提供安全封装

#[cfg(unix)]
use socket2::Socket;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(unix)]
use std::os::fd::AsRawFd;

use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

/// Accept the next connection, retrying transient accept errors with bounded backoff.
///
/// A connection abort or resource-pressure error on one accept must not take down the
/// whole listener. Errors that show the listening socket itself is unusable (bad fd,
/// not a socket, invalid argument) are returned so the caller can stop the process and
/// let the service manager restart it.
///
/// 接受下一个连接；暂时性的 accept 错误使用有界退避重试，不能因为一次连接
/// 抖动或资源压力就让整个监听器退出。表明监听套接字本身已不可用的错误
/// （坏 fd、非套接字、无效参数）会直接返回，由调用方结束进程交给服务管理器重启。
pub async fn accept_with_retry(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
    const MAX_BACKOFF: Duration = Duration::from_secs(1);

    let mut backoff = INITIAL_BACKOFF;
    loop {
        match listener.accept().await {
            Ok(accepted) => return Ok(accepted),
            Err(error) if accept_error_is_transient(&error) => {
                warn!(
                    error = %error,
                    retry_in_ms = backoff.as_millis() as u64,
                    "accept failed; retrying"
                );
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Whether an accept error is transient. Unknown errors default to retryable so a
/// busy host does not lose its listener over an unexpected connection-level failure.
/// 判断 accept 错误是否可重试。未知错误按可重试处理，避免忙碌主机因意外的连接级
/// 错误失去监听器；只有明确表示监听套接字不可用的错误才返回 false。
fn accept_error_is_transient(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData
    ) {
        return false;
    }

    #[cfg(unix)]
    if let Some(code) = error.raw_os_error()
        && matches!(code, libc::EBADF | libc::EFAULT | libc::ENOTSOCK)
    {
        return false;
    }

    #[cfg(windows)]
    if let Some(code) = error.raw_os_error()
        && matches!(code, 10009 | 10014 | 10022 | 10038)
    {
        // WSAEBADF, WSAEFAULT, WSAEINVAL, WSAENOTSOCK
        return false;
    }

    true
}

/// Safely set IPV6_V6ONLY option on a socket
/// 安全地设置 socket 的 IPV6_V6ONLY 选项
///
/// # Arguments
/// * `socket` - The socket to configure
/// * `enabled` - Whether to enable IPV6_V6ONLY (true = IPv6 only, false = dual-stack)
///
/// # Returns
/// * `Ok(())` - Option set successfully
/// * `Err(io::Error)` - Failed to set option (non-fatal, logged as warning)
#[cfg(unix)]
#[inline]
pub fn set_ipv6_v6only(socket: &Socket, enabled: bool) -> io::Result<()> {
    use libc::{IPPROTO_IPV6, IPV6_V6ONLY, c_int, setsockopt, socklen_t};

    let val: c_int = if enabled { 1 } else { 0 };
    let fd = socket.as_raw_fd();

    let ret = unsafe {
        setsockopt(
            fd,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&val) as socklen_t,
        )
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Safely set SO_REUSEPORT option on a socket
/// 安全地设置 socket 的 SO_REUSEPORT 选项
///
/// # Arguments
/// * `socket` - The socket to configure
/// * `enabled` - Whether to enable SO_REUSEPORT
///
/// # Returns
/// * `Ok(())` - Option set successfully
/// * `Err(io::Error)` - Failed to set option or not supported
#[cfg(unix)]
#[inline]
pub fn set_reuseport(socket: &Socket, enabled: bool) -> io::Result<()> {
    use libc::{SO_REUSEPORT, SOL_SOCKET, c_int, setsockopt, socklen_t};

    let val: c_int = if enabled { 1 } else { 0 };
    let fd = socket.as_raw_fd();

    let ret = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEPORT,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&val) as socklen_t,
        )
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Set SO_REUSEPORT with kernel-level load balancing for multi-worker UDP.
/// 为多 worker UDP 设置带内核级负载均衡的 SO_REUSEPORT。
///
/// On FreeBSD, `SO_REUSEPORT` allows multiple sockets to bind to the same port
/// but does NOT distribute incoming packets — all traffic goes to one socket.
/// `SO_REUSEPORT_LB` (0x00010000) is FreeBSD's separate option that enables
/// hash-based packet distribution across sockets in the reuseport group.
/// 为多 worker UDP 设置带内核级负载均衡的 SO_REUSEPORT。
///
/// On Linux, `SO_REUSEPORT` already includes hash-based distribution, so we
/// use it directly.
/// 在 Linux 上，`SO_REUSEPORT` 已包含哈希分发功能，直接使用即可。
///
/// # Arguments
/// * `socket` - The socket to configure
///
/// # Returns
/// * `Ok(())` - Option set successfully
/// * `Err(io::Error)` - Failed to set option or not supported
#[cfg(unix)]
#[inline]
pub fn set_reuseport_lb(socket: &Socket) -> io::Result<()> {
    use libc::{SOL_SOCKET, c_int, setsockopt, socklen_t};
    use std::os::fd::AsRawFd;

    let val: c_int = 1;
    let fd = socket.as_raw_fd();

    // FreeBSD: SO_REUSEPORT_LB (0x00010000) enables hash-based load balancing
    // FreeBSD: SO_REUSEPORT_LB (0x00010000) 启用基于哈希的负载均衡
    #[cfg(target_os = "freebsd")]
    {
        const SO_REUSEPORT_LB: c_int = 0x00010000;
        let ret = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_REUSEPORT_LB,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of_val(&val) as socklen_t,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        // Fall back to plain SO_REUSEPORT if LB variant fails
        // 如果 LB 变体失败，回退到普通 SO_REUSEPORT
    }

    // Linux and fallback: plain SO_REUSEPORT already does load balancing on Linux
    // Linux 和回退：普通 SO_REUSEPORT 在 Linux 上已自带负载均衡
    use libc::SO_REUSEPORT;
    let ret = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEPORT,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&val) as socklen_t,
        )
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
#[inline]
pub fn set_reuseport_lb(_socket: &socket2::Socket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_REUSEPORT_LB not supported on this platform",
    ))
}

/// Non-Unix stub implementations (Windows and other platforms)
/// 非 Unix 系统的存根实现（Windows 和其他平台）
#[cfg(not(unix))]
#[allow(dead_code)] // Stub implementations for cross-platform compatibility
#[inline]
pub fn set_ipv6_v6only(_socket: &socket2::Socket, _enabled: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPV6_V6ONLY not supported on this platform",
    ))
}

#[cfg(not(unix))]
#[allow(dead_code)] // Stub implementation for cross-platform compatibility
#[inline]
pub fn set_reuseport(_socket: &socket2::Socket, _enabled: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_REUSEPORT not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_connection_errors_are_retried() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Interrupted,
        ] {
            assert!(
                accept_error_is_transient(&io::Error::new(kind, "transient")),
                "{kind:?} should be retried"
            );
        }
    }

    #[test]
    fn invalid_input_is_fatal() {
        assert!(!accept_error_is_transient(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid accept state"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn unusable_listener_is_fatal() {
        for code in [libc::EBADF, libc::EFAULT, libc::ENOTSOCK] {
            assert!(
                !accept_error_is_transient(&io::Error::from_raw_os_error(code)),
                "errno {code} must not be retried forever"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resource_exhaustion_is_retried() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS] {
            assert!(
                accept_error_is_transient(&io::Error::from_raw_os_error(code)),
                "errno {code} should be retried with backoff"
            );
        }
    }
}
