//! How a connection comes into the front, on every system: its place among the open ones, its ClientHello, and the window
//! key the hello proves.

use super::hello::{self, Hello, NoHello};
use super::limits::{Counters, Exceeded, Open};
use partnerit_link::WindowKey;
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;

pub struct Arrived {
    pub hello: Hello,
    /// Bytes in the receive buffer: the hello and what followed it.
    pub peeked: usize,
    /// The window key the hello proves ([`Counters::proof`]).
    pub key: Option<WindowKey>,
    /// The place among the front's open connections; `None` for one that is here by its key alone.
    _open: Option<Open>,
}

pub enum NotArrived {
    Limit(Exceeded),
    Hello(NoHello),
}

/// Counts a connection from `source` and reads its hello within `limit`. One over a limit gets in when its hello proves
/// a window key; whatever else it says or does not say, the answer is that limit.
pub async fn arrive(counters: &Counters, stream: &TcpStream, source: IpAddr, limit: Duration) -> Result<Arrived, NotArrived> {
    let deadline = Instant::now() + limit;
    match counters.connection(source) {
        Ok(open) => {
            let (hello, peeked) = hello::peek(stream, deadline).await.map_err(NotArrived::Hello)?;
            let key = counters.proof(&hello);
            Ok(Arrived { hello, peeked, key, _open: Some(open) })
        }
        Err(over) => {
            let mut place = counters.unproved();
            let read = tokio::select! {
                biased;
                read = hello::peek(stream, deadline) => read.ok(),
                () = place.taken() => None,
            };
            let proved = read.and_then(|(hello, peeked)| Some((counters.proof(&hello)?, hello, peeked)));
            let Some((key, hello, peeked)) = proved else { return Err(NotArrived::Limit(over)) };
            Ok(Arrived { hello, peeked, key: Some(key), _open: None })
        }
    }
}
