use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpSocket};

use super::{Connector, auth::Source};

/// Server context containing configuration and runtime parameters.
///
/// This struct holds all the necessary configuration for running a proxy server,
/// including network settings, connection limits, timeouts, and authentication.
#[derive(Clone)]
pub struct Context {
    /// The socket address to bind the server to
    pub bind: SocketAddr,

    /// Per-listener accepted TCP sessions and their remaining HTTP work;
    /// MASQUE counts CONNECT-UDP tunnels instead. Must pass validate_concurrent.
    pub concurrent: u32,

    /// Connection timeout in seconds
    pub connect_timeout: u64,

    /// Authentication mode for client connections
    pub(crate) auth: Source,

    /// Network connector for establishing outbound connections
    pub connector: Connector,
}

impl Context {
    /// Resolve ephemeral ports once, before cloning the context for acceptors.
    pub(super) fn listen(&mut self) -> std::io::Result<TcpListener> {
        let socket = if self.bind.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.set_nodelay(true)?;
        socket.set_reuseaddr(true)?;
        socket.bind(self.bind)?;
        let listener = socket.listen(self.concurrent)?;
        if self.bind.port() == 0 {
            self.bind = listener.local_addr()?;
        }
        Ok(listener)
    }
}
