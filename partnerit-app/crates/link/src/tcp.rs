//! The TCP socket under a link (WSS): no Nagle delay, and a small unsent-data limit.
//!
//! The link's tiers order what the link writes; they cannot reorder what the kernel already holds. With the default
//! send buffer a desktop view fills the socket with pictures and a keystroke's echo waits behind them (spike 9.0c: 625
//! ms at 5 Mbit/s and 80 ms). `TCP_NOTSENT_LOWAT` makes the socket writable only while less than [`NOTSENT_LOWAT`]
//! bytes wait unsent, so the rest waits in the link, where control and terminal bytes go first (107 ms in the same
//! spike, with pieces of [`crate::PIECE`]).

/// The unsent bytes a link's TCP socket may hold.
pub const NOTSENT_LOWAT: usize = 8 * 1024;

/// Sets the socket options of a link's TCP connection. Failures are ignored: the link works without them, only a
/// keystroke's echo is slower while a desktop view streams.
pub fn tune_tcp(s: &tokio::net::TcpStream) {
    let _ = s.set_nodelay(true);
    set_notsent_lowat(s);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_notsent_lowat(s: &tokio::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let n = NOTSENT_LOWAT as libc::c_int;
    // SAFETY: a valid socket descriptor, an option of the TCP level and a pointer to an int of the size given.
    unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            &n as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

// Elsewhere (Windows; macOS, whose option the libc crate does not name) the link's frame byte window (`pace.rs`) bounds
// the queue alone.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_notsent_lowat(_s: &tokio::net::TcpStream) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_limit_is_set() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        tune_tcp(&c);
        use std::os::fd::AsRawFd;
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: as above, reading the option back into an int.
        let r = unsafe { libc::getsockopt(c.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, &mut v as *mut libc::c_int as *mut libc::c_void, &mut len) };
        assert_eq!((r, v as usize), (0, NOTSENT_LOWAT));
        assert!(c.nodelay().unwrap());
    }
}
