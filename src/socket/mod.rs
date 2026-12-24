use crate::{Executor, ProtocolIdentity};
use parking_lot::RwLock;
use recv::*;
use send::*;
use socket2::{Domain, Protocol, SockRef, Socket as Socket2, Type};
use std::{
    collections::HashMap,
    io::{Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

mod filter;
pub(crate) mod recv;
pub(crate) mod send;

pub use filter::{
    FilterConfig,
    rate_limiter::{RateLimiter, RateLimiterBuilder},
};
pub use recv::UnrecognizedFrame;

/// Configuration for the sockets to listen on.
///
/// Default implementation is the UNSPECIFIED ipv4 address with port 9000.
#[derive(Clone, Debug)]
pub enum ListenConfig {
    Ipv4 {
        ip: Ipv4Addr,
        port: u16,
    },
    Ipv6 {
        ip: Ipv6Addr,
        port: u16,
    },
    DualStack {
        ipv4: Ipv4Addr,
        ipv4_port: u16,
        ipv6: Ipv6Addr,
        ipv6_port: u16,
    },
    /// Use pre-created UDP sockets. This allows sharing sockets with other protocol handlers.
    ///
    /// The IPv6 socket must be restricted to IPv6 (`IPV6_V6ONLY`), like the ones we create. Note
    /// that this is not the default on every platform, e.g. on Linux. A dual-stack socket is
    /// rejected: it exchanges packets with IPv4 peers using their IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`), which are not what these peers are known by.
    FromSockets {
        ipv4: Option<Arc<UdpSocket>>,
        ipv6: Option<Arc<UdpSocket>>,
    },
}

/// Convenience objects for setting up the recv handler.
pub(crate) struct SocketConfig {
    /// The executor to spawn the tasks.
    pub executor: Box<dyn Executor + Send + Sync>,
    /// Configuration details for the packet filter.
    pub filter_config: FilterConfig,
    /// Type of socket to create.
    pub listen_config: ListenConfig,
    /// If the filter is enabled this sets the default timeout for bans enacted by the filter.
    pub ban_duration: Option<Duration>,
    /// The expected responses reference.
    pub expected_responses: Arc<RwLock<HashMap<SocketAddr, usize>>>,
    /// The local node id used to decrypt messages.
    pub local_node_id: enr::NodeId,
    /// The protocol identity used in sent and received packets.
    pub protocol_identity: ProtocolIdentity,
}

/// Creates the UDP socket and handles the exit futures for the send/recv UDP handlers.
pub(crate) struct Socket {
    pub send: mpsc::Sender<OutboundPacket>,
    pub recv: mpsc::Receiver<RecvPacket>,
    sender_exit: Option<oneshot::Sender<()>>,
    recv_exit: Option<oneshot::Sender<()>>,
}

impl Socket {
    /// This creates and binds a new UDP socket.
    // In general this function can be expanded to handle more advanced socket creation.
    async fn new_socket(socket_addr: &SocketAddr) -> Result<UdpSocket, Error> {
        match socket_addr {
            SocketAddr::V4(ip4) => UdpSocket::bind(ip4).await,
            SocketAddr::V6(ip6) => {
                let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
                socket.set_only_v6(true)?;
                socket.set_nonblocking(true)?;
                socket.bind(&SocketAddr::V6(*ip6).into())?;
                UdpSocket::from_std(socket.into())
            }
        }
    }

    /// Creates a UDP socket, spawns a send/recv task and returns the channels.
    /// If this struct is dropped, the send/recv tasks will shutdown.
    /// This needs to be run inside of a tokio executor.
    pub(crate) async fn new(config: SocketConfig) -> Result<Self, Error> {
        let SocketConfig {
            executor,
            filter_config,
            listen_config,
            ban_duration,
            expected_responses,
            local_node_id,
            protocol_identity,
        } = config;

        // For recv socket, intentionally forgetting which socket is the ipv4 and which is the ipv6 one.
        let (first_recv, second_recv, send_ipv4, send_ipv6): (
            Arc<UdpSocket>,
            Option<_>,
            Option<_>,
            Option<_>,
        ) = match listen_config {
            ListenConfig::Ipv4 { ip, port } => {
                let ipv4_socket = Arc::new(Socket::new_socket(&(ip, port).into()).await?);
                (ipv4_socket.clone(), None, Some(ipv4_socket), None)
            }
            ListenConfig::Ipv6 { ip, port } => {
                let ipv6_socket = Arc::new(Socket::new_socket(&(ip, port).into()).await?);
                (ipv6_socket.clone(), None, None, Some(ipv6_socket))
            }
            ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6,
                ipv6_port,
            } => {
                let ipv4_socket = Arc::new(Socket::new_socket(&(ipv4, ipv4_port).into()).await?);
                let ipv6_socket = Arc::new(Socket::new_socket(&(ipv6, ipv6_port).into()).await?);
                (
                    ipv4_socket.clone(),
                    Some(ipv6_socket.clone()),
                    Some(ipv4_socket),
                    Some(ipv6_socket),
                )
            }
            ListenConfig::FromSockets { ipv4, ipv6 } => {
                // Everything from the `IpMode` to the socket a packet is sent on is derived from
                // which of the two a socket was passed in as, so ensure they are what they claim
                // to be.
                if let Some(v4) = &ipv4
                    && !v4.local_addr()?.is_ipv4()
                {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "The socket provided for ipv4 is not an IPv4 socket",
                    ));
                }
                if let Some(v6) = &ipv6 {
                    if !v6.local_addr()?.is_ipv6() {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "The socket provided for ipv6 is not an IPv6 socket",
                        ));
                    }
                    // A dual-stack socket exchanges packets with IPv4 peers using their
                    // IPv4-mapped IPv6 addresses. Such an address can not be matched against the
                    // one in the ENR of the peer, and is a second identity next to the one the
                    // peer has on an IPv4 socket.
                    if !SockRef::from(v6.as_ref()).only_v6()? {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "The socket provided for ipv6 is a dual-stack socket. It must be \
                             restricted to IPv6 (IPV6_V6ONLY)",
                        ));
                    }
                }

                match (ipv4, ipv6) {
                    (Some(v4), Some(v6)) => (v4.clone(), Some(v6.clone()), Some(v4), Some(v6)),
                    (Some(v4), None) => (v4.clone(), None, Some(v4), None),
                    (None, Some(v6)) => (v6.clone(), None, None, Some(v6)),
                    (None, None) => {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "At least one socket must be provided",
                        ));
                    }
                }
            }
        };

        // spawn the recv handler
        let recv_config = RecvHandlerConfig {
            filter_config,
            executor: executor.clone(),
            recv: first_recv,
            second_recv,
            local_node_id,
            protocol_identity,
            expected_responses,
            ban_duration,
        };

        let (recv, recv_exit) = RecvHandler::spawn(recv_config);
        // spawn the sender handler
        let (send, sender_exit) = SendHandler::spawn(executor, send_ipv4, send_ipv6);

        Ok(Socket {
            send,
            recv,
            sender_exit: Some(sender_exit),
            recv_exit: Some(recv_exit),
        })
    }
}

impl ListenConfig {
    /// If an [`IpAddr`] is known, a ListenConfig can be created based on the version. This will
    /// not create a dual stack configuration.
    pub fn from_ip(ip: IpAddr, port: u16) -> ListenConfig {
        match ip {
            IpAddr::V4(ip) => ListenConfig::Ipv4 { ip, port },
            IpAddr::V6(ip) => ListenConfig::Ipv6 { ip, port },
        }
    }

    /// Allows optional ipv4 and ipv6 addresses to be entered to create a [`ListenConfig`]. If both
    /// are specified a dual-stack configuration will result. This will panic if both parameters
    /// are None.
    pub fn from_two_sockets(
        ipv4: Option<SocketAddrV4>,
        ipv6: Option<SocketAddrV6>,
    ) -> ListenConfig {
        match (ipv4, ipv6) {
            (Some(ipv4), None) => ListenConfig::Ipv4 {
                ip: *ipv4.ip(),
                port: ipv4.port(),
            },
            (None, Some(ipv6)) => ListenConfig::Ipv6 {
                ip: *ipv6.ip(),
                port: ipv6.port(),
            },
            (Some(ipv4), Some(ipv6)) => ListenConfig::DualStack {
                ipv4: *ipv4.ip(),
                ipv4_port: ipv4.port(),
                ipv6: *ipv6.ip(),
                ipv6_port: ipv6.port(),
            },
            (None, None) => panic!("At least one IP address must be entered."),
        }
    }

    // Overrides the ipv4 address and port of ipv4 and dual stack configurations. Ipv6
    // configurations are added ipv4 info making them into dual stack configs.
    /// Sets an ipv4 socket. This will override any past ipv4 configuration and will promote the configuration to dual socket if an ipv6 socket is configured.
    pub fn with_ipv4(self, ip: Ipv4Addr, port: u16) -> ListenConfig {
        match self {
            ListenConfig::Ipv4 { .. } => ListenConfig::Ipv4 { ip, port },
            ListenConfig::Ipv6 {
                ip: ipv6,
                port: ipv6_port,
            } => ListenConfig::DualStack {
                ipv4: ip,
                ipv4_port: port,
                ipv6,
                ipv6_port,
            },
            ListenConfig::DualStack {
                ipv6, ipv6_port, ..
            } => ListenConfig::DualStack {
                ipv4: ip,
                ipv4_port: port,
                ipv6,
                ipv6_port,
            },
            ListenConfig::FromSockets { .. } => {
                panic!(
                    "`with_ipv4` cannot be called on `FromSockets`; sockets are already provided"
                )
            }
        }
    }

    // Overrides the ipv6 address and port of ipv6 and dual stack configurations. Ipv4
    // configurations are added ipv6 info making them into dual stack configs.
    /// Sets an ipv6 socket. This will override any past ipv6 configuration and will promote the configuration to dual socket if an ipv4 socket is configured.
    pub fn with_ipv6(self, ip: Ipv6Addr, port: u16) -> ListenConfig {
        match self {
            ListenConfig::Ipv6 { .. } => ListenConfig::Ipv6 { ip, port },
            ListenConfig::Ipv4 {
                ip: ipv4,
                port: ipv4_port,
            } => ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6: ip,
                ipv6_port: port,
            },
            ListenConfig::DualStack {
                ipv4, ipv4_port, ..
            } => ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6: ip,
                ipv6_port: port,
            },
            ListenConfig::FromSockets { .. } => {
                panic!(
                    "`with_ipv6` cannot be called on `FromSockets`; sockets are already provided"
                )
            }
        }
    }
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9000,
        }
    }
}

impl From<SocketAddr> for ListenConfig {
    fn from(socket_addr: SocketAddr) -> Self {
        match socket_addr {
            SocketAddr::V4(socket) => ListenConfig::Ipv4 {
                ip: *socket.ip(),
                port: socket.port(),
            },
            SocketAddr::V6(socket) => ListenConfig::Ipv6 {
                ip: *socket.ip(),
                port: socket.port(),
            },
        }
    }
}

impl Drop for Socket {
    // close the send/recv handlers
    fn drop(&mut self) {
        let _ = self
            .sender_exit
            .take()
            .expect("Exit always exists")
            .send(());
        let _ = self.recv_exit.take().expect("Exit always exists").send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TokioExecutor;
    use enr::NodeId;

    fn socket_config(listen_config: ListenConfig) -> SocketConfig {
        SocketConfig {
            executor: Box::<TokioExecutor>::default(),
            filter_config: FilterConfig {
                enabled: false,
                rate_limiter: None,
                max_nodes_per_ip: None,
                max_bans_per_ip: None,
            },
            listen_config,
            ban_duration: None,
            expected_responses: Default::default(),
            local_node_id: NodeId::random(),
            protocol_identity: Default::default(),
        }
    }

    /// Binds an IPv6 socket to a free port. Returns `None` if the host does not support it.
    fn ipv6_socket(ip: Ipv6Addr, only_v6: bool) -> Option<Arc<UdpSocket>> {
        let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        socket.set_only_v6(only_v6).ok()?;
        socket.set_nonblocking(true).ok()?;
        socket.bind(&SocketAddr::from((ip, 0)).into()).ok()?;
        UdpSocket::from_std(socket.into()).ok().map(Arc::new)
    }

    /// A dual-stack socket exchanges packets with IPv4 peers using their IPv4-mapped addresses,
    /// which we can not handle, so it must not be accepted.
    #[tokio::test]
    async fn provided_dual_stack_socket_is_rejected() {
        let Some(dual_stack) = ipv6_socket(Ipv6Addr::UNSPECIFIED, false) else {
            tracing::error!("Dual-stack sockets are not supported. Test won't be run.");
            return;
        };
        let ipv4 = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());

        // On its own as well as next to an IPv4 socket.
        for ipv4 in [None, Some(ipv4)] {
            let result = Socket::new(socket_config(ListenConfig::FromSockets {
                ipv4,
                ipv6: Some(dual_stack.clone()),
            }))
            .await;
            assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn provided_ipv6_only_socket_is_accepted() {
        let Some(ipv6_only) = ipv6_socket(Ipv6Addr::UNSPECIFIED, true) else {
            tracing::error!("IPv6 is not supported. Test won't be run.");
            return;
        };
        let ipv4 = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());

        for ipv4 in [None, Some(ipv4)] {
            let result = Socket::new(socket_config(ListenConfig::FromSockets {
                ipv4,
                ipv6: Some(ipv6_only.clone()),
            }))
            .await;
            assert!(result.is_ok());
        }
    }

    #[tokio::test]
    async fn provided_sockets_must_match_their_ip_version() {
        let ipv4_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());

        let result = Socket::new(socket_config(ListenConfig::FromSockets {
            ipv4: None,
            ipv6: Some(ipv4_socket.clone()),
        }))
        .await;
        assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidInput);

        if let Some(ipv6_socket) = ipv6_socket(Ipv6Addr::LOCALHOST, true) {
            let result = Socket::new(socket_config(ListenConfig::FromSockets {
                ipv4: Some(ipv6_socket),
                ipv6: None,
            }))
            .await;
            assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidInput);
        } else {
            tracing::error!("IPv6 is not supported. IPv6 sockets won't be tested.");
        }

        let result = Socket::new(socket_config(ListenConfig::FromSockets {
            ipv4: Some(ipv4_socket),
            ipv6: None,
        }))
        .await;
        assert!(result.is_ok());
    }
}
