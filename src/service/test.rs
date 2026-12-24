#![cfg(test)]

use super::*;

use crate::{
    ConfigBuilder, Enr,
    discv5::test::generate_deterministic_keypair,
    handler::Handler,
    kbucket,
    kbucket::{BucketInsertResult, KBucketsTable, NodeStatus},
    metrics::METRICS,
    node_info::NodeContact,
    query_pool::{QueryId, QueryPool},
    rpc::RequestId,
    service::{ActiveRequest, Service},
    socket::ListenConfig,
};
use enr::CombinedKey;
use parking_lot::RwLock;
use rand;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::{
    mpsc,
    mpsc::{Sender, UnboundedReceiver},
    oneshot,
};

/// Default UDP port number to use for tests requiring UDP exposure
pub const DEFAULT_UDP_PORT: u16 = 0;

fn _connected_state() -> NodeStatus {
    NodeStatus {
        state: ConnectionState::Connected,
        direction: ConnectionDirection::Outgoing,
    }
}

fn disconnected_state() -> NodeStatus {
    NodeStatus {
        state: ConnectionState::Disconnected,
        direction: ConnectionDirection::Outgoing,
    }
}

fn init() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
}

async fn build_service_with(
    local_enr: Arc<RwLock<Enr>>,
    enr_key: Arc<RwLock<CombinedKey>>,
    filters: bool,
    listen_config: ListenConfig,
    ip_mode: IpMode,
) -> Service {
    let config = ConfigBuilder::new(listen_config)
        .executor(Box::<crate::executor::TokioExecutor>::default())
        .build();
    // build the session service
    let (_handler_exit, handler_send, handler_recv) =
        Handler::spawn(local_enr.clone(), enr_key.clone(), config.clone())
            .await
            .unwrap();

    let (table_filter, bucket_filter) = if filters {
        (
            Some(Box::new(kbucket::filter::IpTableFilter) as Box<dyn kbucket::filter::Filter<Enr>>),
            Some(Box::new(kbucket::filter::IpBucketFilter) as Box<dyn kbucket::filter::Filter<Enr>>),
        )
    } else {
        (None, None)
    };

    let kbuckets = Arc::new(RwLock::new(KBucketsTable::new(
        local_enr.read().node_id().into(),
        Duration::from_secs(60),
        config.incoming_bucket_limit,
        table_filter,
        bucket_filter,
    )));

    // create the required channels
    let (_discv5_send, discv5_recv) = mpsc::channel(30);
    let (_exit_send, exit) = oneshot::channel();

    let connectivity_state = ConnectivityState::new(config.auto_nat_listen_duration);
    let startup_enr_udp4 = local_enr.read().udp4();
    let startup_enr_udp6 = local_enr.read().udp6();

    Service {
        local_enr,
        enr_key,
        kbuckets,
        queries: QueryPool::new(config.query_timeout),
        active_requests: Default::default(),
        active_nodes_responses: HashMap::new(),
        ip_votes: None,
        handler_send,
        handler_recv,
        handler_exit: Some(_handler_exit),
        peers_to_ping: HashSetDelay::new(config.ping_interval),
        discv5_recv,
        event_stream: None,
        exit,
        config,
        ip_mode,
        connectivity_state,
        startup_enr_udp4,
        startup_enr_udp6,
    }
}

async fn build_service(
    local_enr: Arc<RwLock<Enr>>,
    enr_key: Arc<RwLock<CombinedKey>>,
    filters: bool,
) -> Service {
    let listen_config = ListenConfig::Ipv4 {
        ip: local_enr.read().ip4().unwrap(),
        port: local_enr.read().udp4().unwrap(),
    };
    build_service_with(local_enr, enr_key, filters, listen_config, IpMode::Ip4).await
}

async fn build_service_ipv6(
    local_enr: Arc<RwLock<Enr>>,
    enr_key: Arc<RwLock<CombinedKey>>,
    filters: bool,
) -> Service {
    let listen_config = ListenConfig::Ipv6 {
        ip: local_enr.read().ip6().unwrap(),
        port: local_enr.read().udp6().unwrap(),
    };
    build_service_with(local_enr, enr_key, filters, listen_config, IpMode::Ip6).await
}

fn build_service_for_ip_vote(
    local_enr: Arc<RwLock<Enr>>,
    enr_key: Arc<RwLock<CombinedKey>>,
    listen_config: ListenConfig,
    ip_mode: IpMode,
    vote_threshold: usize,
) -> Service {
    let config = ConfigBuilder::new(listen_config)
        .enr_peer_update_min(vote_threshold)
        .auto_nat_listen_duration(None)
        .build();

    let (handler_send, _handler_recv_fake) = mpsc::unbounded_channel();
    let (_handler_send_fake, handler_recv) = mpsc::channel(1000);
    let (_discv5_send, discv5_recv) = mpsc::channel(30);
    let (_exit_send, exit) = oneshot::channel();

    let kbuckets = Arc::new(RwLock::new(KBucketsTable::new(
        local_enr.read().node_id().into(),
        Duration::from_secs(60),
        config.incoming_bucket_limit,
        None,
        None,
    )));
    let startup_enr_udp4 = local_enr.read().udp4();
    let startup_enr_udp6 = local_enr.read().udp6();

    Service {
        local_enr,
        enr_key,
        kbuckets,
        queries: QueryPool::new(config.query_timeout),
        active_requests: Default::default(),
        active_nodes_responses: HashMap::new(),
        ip_votes: Some(IpVote::new(vote_threshold, Duration::from_secs(10000))),
        handler_send,
        handler_recv,
        handler_exit: None,
        peers_to_ping: HashSetDelay::new(config.ping_interval),
        discv5_recv,
        event_stream: None,
        exit,
        config,
        ip_mode,
        connectivity_state: ConnectivityState::new(None),
        startup_enr_udp4,
        startup_enr_udp6,
    }
}

fn build_non_handler_service(
    local_enr: Arc<RwLock<Enr>>,
    enr_key: Arc<RwLock<CombinedKey>>,
    filters: bool,
) -> (Service, UnboundedReceiver<HandlerIn>, Sender<HandlerOut>) {
    let listen_config = ListenConfig::Ipv4 {
        ip: local_enr.read().ip4().unwrap(),
        port: local_enr.read().udp4().unwrap(),
    };
    let config = ConfigBuilder::new(listen_config).build();

    // Fake's the handler with empty channels.
    let (handler_send, handler_recv_fake) = mpsc::unbounded_channel();
    let (handler_send_fake, handler_recv) = mpsc::channel(1000);

    let (table_filter, bucket_filter) = if filters {
        (
            Some(Box::new(kbucket::filter::IpTableFilter) as Box<dyn kbucket::filter::Filter<Enr>>),
            Some(Box::new(kbucket::filter::IpBucketFilter) as Box<dyn kbucket::filter::Filter<Enr>>),
        )
    } else {
        (None, None)
    };

    let kbuckets = Arc::new(RwLock::new(KBucketsTable::new(
        local_enr.read().node_id().into(),
        Duration::from_secs(60),
        config.incoming_bucket_limit,
        table_filter,
        bucket_filter,
    )));

    let ip_vote = IpVote::new(10, Duration::from_secs(10000));

    // create the required channels.
    let (_discv5_send, discv5_recv) = mpsc::channel(30);
    let (_exit_send, exit) = oneshot::channel();

    let connectivity_state = ConnectivityState::new(config.auto_nat_listen_duration);
    let startup_enr_udp4 = local_enr.read().udp4();
    let startup_enr_udp6 = local_enr.read().udp6();

    let service = Service {
        local_enr,
        enr_key,
        kbuckets,
        queries: QueryPool::new(config.query_timeout),
        active_requests: Default::default(),
        active_nodes_responses: HashMap::new(),
        ip_votes: Some(ip_vote),
        handler_send,
        handler_recv,
        handler_exit: None,
        peers_to_ping: HashSetDelay::new(config.ping_interval),
        discv5_recv,
        event_stream: None,
        exit,
        config,
        ip_mode: IpMode::DualStack,
        connectivity_state,
        startup_enr_udp4,
        startup_enr_udp6,
    };
    (service, handler_recv_fake, handler_send_fake)
}

#[tokio::test]
async fn test_updating_connection_on_ping() {
    init();
    let enr_key1 = CombinedKey::generate_secp256k1();
    let ip = "127.0.0.1".parse().unwrap();
    let enr = Enr::builder()
        .ip4(ip)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key1)
        .unwrap();
    let ip2 = "127.0.0.1".parse().unwrap();
    let enr_key2 = CombinedKey::generate_secp256k1();
    let enr2 = Enr::builder()
        .ip4(ip2)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key2)
        .unwrap();

    let mut service = build_service(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key1)),
        false,
    )
    .await;
    // Set up service with one disconnected node
    let key = kbucket::Key::from(enr2.node_id());
    if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
        match entry.insert(enr2.clone(), disconnected_state()) {
            BucketInsertResult::Inserted => {}
            BucketInsertResult::Full => {
                panic!("Can't be full");
            }
            BucketInsertResult::Pending { .. } => {}
            _ => panic!("Could not be inserted"),
        }
    }

    // Add a fake request
    let response = Response {
        id: RequestId(vec![1]),
        body: ResponseBody::Pong {
            enr_seq: 2,
            ip: ip2.into(),
            port: 9000.try_into().unwrap(),
        },
    };

    let node_contact: NodeContact = enr2.into();
    let expected_return_addr = node_contact.node_address();

    service.active_requests.insert(
        RequestId(vec![1]),
        ActiveRequest {
            contact: node_contact,
            request_body: RequestBody::Ping { enr_seq: 2 },
            query_id: Some(QueryId(1)),
            callback: None,
        },
    );

    // Handle the ping and expect the disconnected Node to become connected
    service.handle_rpc_response(expected_return_addr, response);
    let buckets = service.kbuckets.read();
    let node = buckets.iter_ref().next().unwrap();
    assert!(node.status.is_connected())
}

#[tokio::test]
async fn test_connection_direction_on_inject_session_established() {
    init();

    let enr_key1 = CombinedKey::generate_secp256k1();
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let enr = Enr::builder()
        .ip4(ip)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key1)
        .unwrap();

    let enr_key2 = CombinedKey::generate_secp256k1();
    let ip2 = std::net::Ipv4Addr::LOCALHOST;
    let enr2 = Enr::builder()
        .ip4(ip2)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key2)
        .unwrap();

    let mut service = build_service(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key1)),
        false,
    )
    .await;

    let key = &kbucket::Key::from(enr2.node_id());

    let dummy_socket = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 80);
    // Test that the existing connection direction is not updated.
    // Incoming
    service.inject_session_established(enr2.clone(), &dummy_socket, ConnectionDirection::Incoming);
    let status = service.kbuckets.read().iter_ref().next().unwrap().status;
    assert!(status.is_connected());
    assert_eq!(ConnectionDirection::Incoming, status.direction);

    service.inject_session_established(enr2.clone(), &dummy_socket, ConnectionDirection::Outgoing);
    let status = service.kbuckets.read().iter_ref().next().unwrap().status;
    assert!(status.is_connected());
    assert_eq!(ConnectionDirection::Incoming, status.direction);

    // (disconnected) Outgoing
    let result = service.kbuckets.write().update_node_status(
        key,
        ConnectionState::Disconnected,
        Some(ConnectionDirection::Outgoing),
    );
    assert!(matches!(result, UpdateResult::Updated));
    service.inject_session_established(enr2.clone(), &dummy_socket, ConnectionDirection::Incoming);
    let status = service.kbuckets.read().iter_ref().next().unwrap().status;
    assert!(status.is_connected());
    assert_eq!(ConnectionDirection::Outgoing, status.direction);
}

#[tokio::test]
async fn test_handling_concurrent_responses() {
    init();

    // Seed is chosen such that all nodes are in the 256th distance of the first node.
    let seed = 1652;
    let mut keypairs = generate_deterministic_keypair(5, seed);

    let mut service = {
        let enr_key = keypairs.pop().unwrap();
        let enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(10005)
            .build(&enr_key)
            .unwrap();
        build_service(
            Arc::new(RwLock::new(enr)),
            Arc::new(RwLock::new(enr_key)),
            false,
        )
        .await
    };

    let node_contact: NodeContact = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(10006)
        .build(&keypairs.remove(0))
        .unwrap()
        .into();
    let node_address = node_contact.node_address();

    // Add fake requests
    // Request1
    service.active_requests.insert(
        RequestId(vec![1]),
        ActiveRequest {
            contact: node_contact.clone(),
            request_body: RequestBody::FindNode {
                distances: vec![254, 255, 256],
            },
            query_id: Some(QueryId(1)),
            callback: None,
        },
    );
    // Request2
    service.active_requests.insert(
        RequestId(vec![2]),
        ActiveRequest {
            contact: node_contact,
            request_body: RequestBody::FindNode {
                distances: vec![254, 255, 256],
            },
            query_id: Some(QueryId(2)),
            callback: None,
        },
    );

    assert_eq!(3, keypairs.len());
    let mut enrs_for_response = keypairs
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Enr::builder()
                .ip4(Ipv4Addr::LOCALHOST)
                .udp4(10007 + i as u16)
                .build(key)
                .unwrap()
        })
        .collect::<Vec<_>>();

    // Response to `Request1` is sent as two separate messages in total. Handle the first one of the
    // messages here.
    service.handle_rpc_response(
        node_address.clone(),
        Response {
            id: RequestId(vec![1]),
            body: ResponseBody::Nodes {
                total: 2,
                nodes: vec![enrs_for_response.pop().unwrap()],
            },
        },
    );
    // Service has still two active requests since we are waiting for the second NODE response to
    // `Request1`.
    assert_eq!(2, service.active_requests.len());
    // Service stores the first response to `Request1` into `active_nodes_responses`.
    assert!(!service.active_nodes_responses.is_empty());

    // Second, handle a response to *`Request2`* before the second response to `Request1`.
    service.handle_rpc_response(
        node_address.clone(),
        Response {
            id: RequestId(vec![2]),
            body: ResponseBody::Nodes {
                total: 1,
                nodes: vec![enrs_for_response.pop().unwrap()],
            },
        },
    );
    // `Request2` is completed so now the number of active requests should be one.
    assert_eq!(1, service.active_requests.len());
    // Service still keeps the first response in `active_nodes_responses`.
    assert!(!service.active_nodes_responses.is_empty());

    // Finally, handle the second response to `Request1`.
    service.handle_rpc_response(
        node_address,
        Response {
            id: RequestId(vec![1]),
            body: ResponseBody::Nodes {
                total: 2,
                nodes: vec![enrs_for_response.pop().unwrap()],
            },
        },
    );
    assert!(service.active_requests.is_empty());
    assert!(service.active_nodes_responses.is_empty());
}

fn generate_rand_ipv4() -> Ipv4Addr {
    let a: u8 = rand::random();
    let b: u8 = rand::random();
    let c: u8 = rand::random();
    let d: u8 = rand::random();
    Ipv4Addr::new(a, b, c, d)
}

fn generate_rand_ipv6() -> Ipv6Addr {
    let a: u16 = rand::random();
    let b: u16 = rand::random();
    let c: u16 = rand::random();
    let d: u16 = rand::random();
    let e: u16 = rand::random();
    let f: u16 = rand::random();
    let g: u16 = rand::random();
    let h: u16 = rand::random();
    Ipv6Addr::new(a, b, c, d, e, f, g, h)
}

fn random_connection_direction() -> ConnectionDirection {
    let outgoing: bool = rand::random();
    if outgoing {
        ConnectionDirection::Outgoing
    } else {
        ConnectionDirection::Incoming
    }
}

#[tokio::test]
async fn test_ipv6_update_amongst_ipv4_dominated_network() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let local_enr = Enr::builder()
        .ip4(ip)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key)
        .unwrap();

    let (mut service, mut handler_recv, _handler_send) = build_non_handler_service(
        Arc::new(RwLock::new(local_enr)),
        Arc::new(RwLock::new(enr_key)),
        false,
    );

    // Load up the routing table with 100 random ENRs.

    let dummy_socket = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 80);

    for _ in 0..100 {
        let key = CombinedKey::generate_secp256k1();
        let ip = generate_rand_ipv4();
        let enr = Enr::builder()
            .ip4(ip)
            .udp4(DEFAULT_UDP_PORT)
            .build(&key)
            .unwrap();

        let direction = random_connection_direction();
        service.inject_session_established(enr.clone(), &dummy_socket, direction);
    }

    // Attempt to add 10 IPv6 nodes and expect that we attempt to send 10 PING's to IPv6 nodes.
    for _ in 0..10 {
        let key = CombinedKey::generate_secp256k1();
        let ip = generate_rand_ipv6();
        let enr = Enr::builder()
            .ip6(ip)
            .udp6(DEFAULT_UDP_PORT)
            .build(&key)
            .unwrap();

        let direction = ConnectionDirection::Outgoing;
        service.inject_session_established(enr.clone(), &dummy_socket, direction);
    }

    // Collect all the messages to the handler and count the PING requests for ENR v6 addresses.
    let mut v6_pings = 0;
    while let Ok(event) = handler_recv.try_recv() {
        if let HandlerIn::Request(contact, request) = event
            && contact.node_address().socket_addr.is_ipv6()
            && matches!(request.body, RequestBody::Ping { .. })
        {
            v6_pings += 1
        }
    }

    // Should be 10 ipv6 pings
    assert_eq!(v6_pings, 10)
}

// Tests that METRICS.ipv4_contactable is set to true once enough incoming connections are received
// during an active auto-NAT listen window.
#[tokio::test]
async fn test_connectivity_metrics_updated_on_incoming_connections() {
    init();

    // Ensure a clean state for the global METRICS.
    METRICS.ipv4_contactable.store(false, Ordering::Relaxed);

    let enr_key = CombinedKey::generate_secp256k1();
    let ip = Ipv4Addr::LOCALHOST;
    let enr = Enr::builder()
        .ip4(ip)
        .udp4(DEFAULT_UDP_PORT)
        .build(&enr_key)
        .unwrap();

    let mut service = build_service(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        false,
    )
    .await;

    let ipv4_socket: SocketAddr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000);

    // Simulate an ENR socket update to start the auto-NAT timer. Without this,
    // received_incoming_connection() returns early because the wait timer is None.
    service.connectivity_state.enr_socket_update(&ipv4_socket);

    // Inject incoming connections. Two are required to reach
    // NUMBER_OF_INCOMING_CONNECTIONS_REQUIRED_TO_BE_VALID.
    let peer_key = CombinedKey::generate_secp256k1();
    let peer_enr = Enr::builder()
        .ip4(ip)
        .udp4(DEFAULT_UDP_PORT)
        .build(&peer_key)
        .unwrap();

    service.inject_session_established(
        peer_enr.clone(),
        &ipv4_socket,
        ConnectionDirection::Incoming,
    );
    service.inject_session_established(
        peer_enr.clone(),
        &ipv4_socket,
        ConnectionDirection::Incoming,
    );

    // ipv4_contactable should now be true.
    assert!(
        METRICS.ipv4_contactable.load(Ordering::Relaxed),
        "ipv4_contactable should be true after receiving enough incoming connections"
    );

    // Clean up to avoid affecting other tests.
    METRICS.ipv4_contactable.store(false, Ordering::Relaxed);
}

// Tests that METRICS.ipv6_contactable is set to true once enough incoming connections are received
// during an active auto-NAT listen window.
#[tokio::test]
async fn test_connectivity_metrics_updated_on_incoming_connections_ipv6() {
    init();

    // Ensure a clean state for the global METRICS.
    METRICS.ipv6_contactable.store(false, Ordering::Relaxed);

    let enr_key = CombinedKey::generate_secp256k1();
    let ip6 = Ipv6Addr::LOCALHOST;
    let enr = Enr::builder()
        .ip6(ip6)
        .udp6(DEFAULT_UDP_PORT)
        .build(&enr_key)
        .unwrap();

    let mut service = build_service_ipv6(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        false,
    )
    .await;

    let ipv6_socket: SocketAddr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 9000);

    // Simulate an ENR socket update to start the auto-NAT timer for IPv6.
    service.connectivity_state.enr_socket_update(&ipv6_socket);

    // Inject incoming connections. Two are required to reach
    // NUMBER_OF_INCOMING_CONNECTIONS_REQUIRED_TO_BE_VALID.
    let peer_key = CombinedKey::generate_secp256k1();
    let peer_enr = Enr::builder()
        .ip6(ip6)
        .udp6(DEFAULT_UDP_PORT)
        .build(&peer_key)
        .unwrap();

    service.inject_session_established(
        peer_enr.clone(),
        &ipv6_socket,
        ConnectionDirection::Incoming,
    );
    service.inject_session_established(
        peer_enr.clone(),
        &ipv6_socket,
        ConnectionDirection::Incoming,
    );

    // ipv6_contactable should now be true.
    assert!(
        METRICS.ipv6_contactable.load(Ordering::Relaxed),
        "ipv6_contactable should be true after receiving enough incoming connections"
    );

    // Clean up to avoid affecting other tests.
    METRICS.ipv6_contactable.store(false, Ordering::Relaxed);
}

#[test]
fn test_discovery_udp_port_prefers_startup_enr_port() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(9010)
        .build(&enr_key)
        .unwrap();
    let service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9020,
        },
        IpMode::Ip4,
        2,
    );

    assert_eq!(service.discovery_udp_port(false), Some(9010));

    service
        .local_enr
        .write()
        .remove_udp_socket(&service.enr_key.read())
        .unwrap();

    assert_eq!(service.discovery_udp_port(false), Some(9010));
}

#[test]
fn test_ip_only_majority_updates_enr_with_enr_port() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(9010)
        .build(&enr_key)
        .unwrap();
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9020,
        },
        IpMode::Ip4,
        2,
    );

    let public_ip: Ipv4Addr = "192.0.2.1".parse().unwrap();
    for i in 0..2 {
        let peer_key = CombinedKey::generate_secp256k1();
        let peer_enr = Enr::builder()
            .ip4(Ipv4Addr::new(10, 0, 0, i + 1))
            .udp4(9000)
            .build(&peer_key)
            .unwrap();
        let key = kbucket::Key::from(peer_enr.node_id());
        if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
            assert!(matches!(
                entry.insert(peer_enr.clone(), _connected_state()),
                BucketInsertResult::Inserted | BucketInsertResult::Pending { .. }
            ));
        }
        service.handle_ip_vote_from_pong(
            peer_enr.node_id(),
            SocketAddr::from((public_ip, 50000 + i as u16)),
        );
    }

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip4(), Some(public_ip));
    assert_eq!(updated.udp4(), Some(9010));
    assert_eq!(
        updated.udp4_socket(),
        Some(std::net::SocketAddrV4::new(public_ip, 9010))
    );
}

#[test]
fn test_ip_only_majority_after_udp_removed_keeps_startup_enr_port() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(9010)
        .build(&enr_key)
        .unwrap();
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9030,
        },
        IpMode::Ip4,
        2,
    );

    service
        .local_enr
        .write()
        .remove_udp_socket(&service.enr_key.read())
        .unwrap();
    assert!(service.local_enr.read().udp4().is_none());
    assert!(service.local_enr.read().ip4().is_none());

    let public_ip: Ipv4Addr = "198.51.100.1".parse().unwrap();
    for i in 0..2 {
        let peer_key = CombinedKey::generate_secp256k1();
        let peer_enr = Enr::builder()
            .ip4(Ipv4Addr::new(10, 0, 1, i + 1))
            .udp4(9000)
            .build(&peer_key)
            .unwrap();
        let key = kbucket::Key::from(peer_enr.node_id());
        if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
            assert!(matches!(
                entry.insert(peer_enr.clone(), _connected_state()),
                BucketInsertResult::Inserted | BucketInsertResult::Pending { .. }
            ));
        }
        service.handle_ip_vote_from_pong(
            peer_enr.node_id(),
            SocketAddr::from((public_ip, 51000 + i as u16)),
        );
    }

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip4(), Some(public_ip));
    assert_eq!(updated.udp4(), Some(9010));
}

#[test]
fn test_socket_majority_still_uses_voted_port() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(9010)
        .build(&enr_key)
        .unwrap();
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9010,
        },
        IpMode::Ip4,
        2,
    );

    let public_ip: Ipv4Addr = "203.0.113.1".parse().unwrap();
    let voted_port = 7777u16;
    for i in 0..3 {
        let peer_key = CombinedKey::generate_secp256k1();
        let peer_enr = Enr::builder()
            .ip4(Ipv4Addr::new(10, 0, 2, i + 1))
            .udp4(9000)
            .build(&peer_key)
            .unwrap();
        let key = kbucket::Key::from(peer_enr.node_id());
        if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
            assert!(matches!(
                entry.insert(peer_enr.clone(), _connected_state()),
                BucketInsertResult::Inserted | BucketInsertResult::Pending { .. }
            ));
        }
        service.handle_ip_vote_from_pong(
            peer_enr.node_id(),
            SocketAddr::from((public_ip, voted_port)),
        );
    }

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip4(), Some(public_ip));
    assert_eq!(updated.udp4(), Some(voted_port));
}

#[test]
fn test_ip_only_majority_updates_enr_with_enr_port_ipv6() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip6(Ipv6Addr::LOCALHOST)
        .udp6(9010)
        .build(&enr_key)
        .unwrap();
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv6 {
            ip: Ipv6Addr::UNSPECIFIED,
            port: 9020,
        },
        IpMode::Ip6,
        2,
    );

    let public_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    for i in 0..2 {
        let peer_key = CombinedKey::generate_secp256k1();
        let peer_enr = Enr::builder()
            .ip6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, (i + 2) as u16))
            .udp6(9000)
            .build(&peer_key)
            .unwrap();
        let key = kbucket::Key::from(peer_enr.node_id());
        if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
            assert!(matches!(
                entry.insert(peer_enr.clone(), _connected_state()),
                BucketInsertResult::Inserted | BucketInsertResult::Pending { .. }
            ));
        }
        service.handle_ip_vote_from_pong(
            peer_enr.node_id(),
            SocketAddr::from((public_ip, 50000 + i as u16)),
        );
    }

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip6(), Some(public_ip));
    assert_eq!(updated.udp6(), Some(9010));
}

fn insert_connected_peer_and_vote_v4(
    service: &mut Service,
    peer_ip: Ipv4Addr,
    observed: SocketAddr,
) {
    let peer_key = CombinedKey::generate_secp256k1();
    let peer_enr = Enr::builder()
        .ip4(peer_ip)
        .udp4(9000)
        .build(&peer_key)
        .unwrap();
    let key = kbucket::Key::from(peer_enr.node_id());
    if let kbucket::Entry::Absent(entry) = service.kbuckets.write().entry(&key) {
        assert!(matches!(
            entry.insert(peer_enr.clone(), _connected_state()),
            BucketInsertResult::Inserted | BucketInsertResult::Pending { .. }
        ));
    }
    service.handle_ip_vote_from_pong(peer_enr.node_id(), observed);
}

#[test]
fn test_ip_only_majority_restores_startup_port_after_socket_majority() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(9010)
        .build(&enr_key)
        .unwrap();
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9020,
        },
        IpMode::Ip4,
        2,
    );

    let public_ip: Ipv4Addr = "192.0.2.1".parse().unwrap();
    for i in 0..3 {
        insert_connected_peer_and_vote_v4(
            &mut service,
            Ipv4Addr::new(10, 0, 3, i + 1),
            SocketAddr::from((public_ip, 7777)),
        );
    }

    let after_socket_majority = service.local_enr.read().clone();
    assert_eq!(after_socket_majority.ip4(), Some(public_ip));
    assert_eq!(after_socket_majority.udp4(), Some(7777));

    // 3 votes on 7777 vs 1 on 7778 still leaves a clear socket majority.
    insert_connected_peer_and_vote_v4(
        &mut service,
        Ipv4Addr::new(10, 0, 3, 4),
        SocketAddr::from((public_ip, 7778)),
    );
    assert_eq!(service.local_enr.read().udp4(), Some(7777));

    // 3 vs 2 leaves no clear socket majority, so the result becomes IP-only
    // and the startup ENR port is restored.
    insert_connected_peer_and_vote_v4(
        &mut service,
        Ipv4Addr::new(10, 0, 3, 5),
        SocketAddr::from((public_ip, 7778)),
    );

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip4(), Some(public_ip));
    assert_eq!(updated.udp4(), Some(9010));
}

#[test]
fn test_ip_only_majority_without_startup_udp_uses_listen_port() {
    init();

    let enr_key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .build(&enr_key)
        .unwrap();
    assert!(enr.udp4().is_none());
    let mut service = build_service_for_ip_vote(
        Arc::new(RwLock::new(enr)),
        Arc::new(RwLock::new(enr_key)),
        ListenConfig::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9030,
        },
        IpMode::Ip4,
        2,
    );

    let public_ip: Ipv4Addr = "198.51.100.1".parse().unwrap();
    for i in 0..2 {
        insert_connected_peer_and_vote_v4(
            &mut service,
            Ipv4Addr::new(10, 0, 4, i + 1),
            SocketAddr::from((public_ip, 51000 + i as u16)),
        );
    }

    let updated = service.local_enr.read().clone();
    assert_eq!(updated.ip4(), Some(public_ip));
    assert_eq!(updated.udp4(), Some(9030));
}

/// A service listening on `port`, a peer at `peer_ip` and `count` records for the peer to
/// answer with.
async fn designated_setup(
    port: u16,
    peer_ip: Ipv4Addr,
    count: usize,
) -> (Service, NodeContact, Vec<Enr>) {
    init();
    let mut keypairs = generate_deterministic_keypair(count + 2, 1652);

    let service = {
        let enr_key = keypairs.pop().unwrap();
        let enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(port)
            .build(&enr_key)
            .unwrap();
        build_service(
            Arc::new(RwLock::new(enr)),
            Arc::new(RwLock::new(enr_key)),
            false,
        )
        .await
    };

    let contact: NodeContact = Enr::builder()
        .ip4(peer_ip)
        .udp4(10006)
        .build(&keypairs.remove(0))
        .unwrap()
        .into();
    let records = keypairs
        .iter()
        .enumerate()
        .map(|(i, key)| {
            Enr::builder()
                .ip4(Ipv4Addr::LOCALHOST)
                .udp4(10007 + i as u16)
                .build(key)
                .unwrap()
        })
        .collect();
    (service, contact, records)
}

/// The distances from `contact` to `records`, sorted and without duplicates.
fn distances_to(contact: &NodeContact, records: &[Enr]) -> Vec<u64> {
    let key: kbucket::Key<NodeId> = contact.node_id().into();
    let mut distances: Vec<u64> = records
        .iter()
        .map(|enr| key.log2_distance(&enr.node_id().into()).unwrap())
        .collect();
    distances.sort_unstable();
    distances.dedup();
    distances
}

/// Inserts a FINDNODE request made of `contact` alone, as `find_node_designated_peer` does.
fn designated_request(
    service: &mut Service,
    contact: &NodeContact,
    distances: Vec<u64>,
) -> oneshot::Receiver<Result<Vec<Enr>, RequestError>> {
    let (callback, receiver) = oneshot::channel();
    service.active_requests.insert(
        RequestId(vec![1]),
        ActiveRequest {
            contact: contact.clone(),
            request_body: RequestBody::FindNode { distances },
            query_id: None,
            callback: Some(CallbackResponse::Nodes(callback)),
        },
    );
    receiver
}

fn nodes_response(total: u64, nodes: Vec<Enr>) -> Response {
    Response {
        id: RequestId(vec![1]),
        body: ResponseBody::Nodes { total, nodes },
    }
}

#[tokio::test]
async fn test_designated_find_node_collects_every_nodes_response() {
    let (mut service, contact, records) = designated_setup(10205, Ipv4Addr::LOCALHOST, 3).await;
    let distances = distances_to(&contact, &records);
    let mut receiver = designated_request(&mut service, &contact, distances);

    // The peer answers in three NODES packets, one record each.
    for (i, record) in records.iter().enumerate() {
        assert!(
            matches!(
                receiver.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "the call resolved after {i} of 3 responses"
        );
        service.handle_rpc_response(
            contact.node_address(),
            nodes_response(3, vec![record.clone()]),
        );
    }

    let mut received = receiver.try_recv().unwrap().unwrap();
    received.sort_by_key(|enr| enr.node_id().raw());
    let mut expected = records;
    expected.sort_by_key(|enr| enr.node_id().raw());
    assert_eq!(received, expected);
    assert!(service.active_requests.is_empty());
    assert!(service.active_nodes_responses.is_empty());
}

#[tokio::test]
async fn test_designated_find_node_returns_partial_results_on_failure() {
    let (mut service, contact, records) = designated_setup(10305, Ipv4Addr::LOCALHOST, 2).await;
    let distances = distances_to(&contact, &records);
    let mut receiver = designated_request(&mut service, &contact, distances);

    service.handle_rpc_response(
        contact.node_address(),
        nodes_response(2, vec![records[0].clone()]),
    );
    assert!(matches!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    service.rpc_failure(RequestId(vec![1]), RequestError::Timeout);

    assert_eq!(
        receiver.try_recv().unwrap().unwrap(),
        vec![records[0].clone()]
    );
    assert!(service.active_requests.is_empty());
    assert!(service.active_nodes_responses.is_empty());
}

#[tokio::test]
async fn test_designated_find_node_drops_records_of_unrequested_distances() {
    // A peer that sends unsolicited distances is banned, and a ban covers its IP, so this one
    // is not on the loopback address other tests use.
    let (mut service, contact, records) =
        designated_setup(10405, Ipv4Addr::new(192, 0, 2, 1), 2).await;
    let present = distances_to(&contact, &records);
    let absent = (1..=256)
        .find(|distance| !present.contains(distance))
        .unwrap();
    let mut receiver = designated_request(&mut service, &contact, vec![absent]);

    service.handle_rpc_response(contact.node_address(), nodes_response(1, records));

    assert_eq!(receiver.try_recv().unwrap().unwrap(), Vec::<Enr>::new());
}

#[tokio::test]
async fn test_designated_find_node_keeps_peer_at_mixed_distances() {
    let (mut service, contact, mut records) =
        designated_setup(10505, Ipv4Addr::new(192, 0, 2, 2), 1).await;
    let mut distances = distances_to(&contact, &records);
    distances.insert(0, 0);
    records.insert(0, contact.enr().unwrap());
    let mut receiver = designated_request(&mut service, &contact, distances);

    service.handle_rpc_response(contact.node_address(), nodes_response(1, records.clone()));
    assert_eq!(receiver.try_recv().unwrap().unwrap(), records);
}
