#![cfg(test)]

use super::*;
use crate::{
    ConfigBuilder, IpMode, return_if_ipv6_is_not_supported,
    rpc::{Request, Response},
};
use std::{
    collections::HashSet,
    convert::TryInto,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
    ops::Add,
};

use crate::{RequestError::SelfRequest, handler::HandlerOut::RequestFailed};
use active_requests::ActiveRequests;
use std::time::Duration;
use tokio::time::sleep;

fn init() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
}

async fn build_handler(
    enr: Enr,
    key: CombinedKey,
    config: Config,
) -> (
    oneshot::Sender<()>,
    mpsc::UnboundedSender<HandlerIn>,
    mpsc::Receiver<HandlerOut>,
    Handler,
) {
    let mut listen_sockets = SmallVec::default();
    listen_sockets.push((Ipv4Addr::LOCALHOST, 9000).into());
    let node_id = enr.node_id();
    let filter_expected_responses = Arc::new(RwLock::new(HashMap::new()));

    let socket = {
        let socket_config = {
            let filter_config = FilterConfig {
                enabled: config.enable_packet_filter,
                rate_limiter: config.filter_rate_limiter.clone(),
                max_nodes_per_ip: config.filter_max_nodes_per_ip,
                max_bans_per_ip: config.filter_max_bans_per_ip,
            };

            socket::SocketConfig {
                executor: config.executor.clone().expect("Executor must exist"),
                filter_config,
                listen_config: config.listen_config.clone(),
                local_node_id: node_id,
                expected_responses: filter_expected_responses.clone(),
                ban_duration: config.ban_duration,
                protocol_identity: Default::default(),
            }
        };

        Socket::new(socket_config).await.unwrap()
    };
    let (handler_send, service_recv) = mpsc::unbounded_channel();
    let (service_send, handler_recv) = mpsc::channel(50);
    let (exit_sender, exit) = oneshot::channel();

    let handler = Handler {
        request_retries: config.request_retries,
        node_id,
        protocol_identity: Default::default(),
        enr: Arc::new(RwLock::new(enr)),
        key: Arc::new(RwLock::new(key)),
        active_requests: ActiveRequests::new(config.request_timeout),
        pending_requests: HashMap::new(),
        filter_expected_responses,
        sessions: LruTimeCache::new(config.session_timeout, Some(config.session_cache_capacity)),
        active_challenges: HashMapDelay::new(config.request_timeout),
        service_recv,
        service_send,
        listen_sockets,
        socket,
        exit,
    };
    (exit_sender, handler_send, handler_recv, handler)
}

macro_rules! arc_rw {
    ( $x: expr ) => {
        Arc::new(RwLock::new($x))
    };
}

#[tokio::test]
// Tests the construction and sending of a simple message
async fn simple_session_message() {
    init();

    let sender_port = 5000;
    let receiver_port = 5001;
    let ip = "127.0.0.1".parse().unwrap();

    let key1 = CombinedKey::generate_secp256k1();
    let key2 = CombinedKey::generate_secp256k1();

    let sender_enr = Enr::builder()
        .ip4(ip)
        .udp4(sender_port)
        .build(&key1)
        .unwrap();
    let receiver_enr = Enr::builder()
        .ip4(ip)
        .udp4(receiver_port)
        .build(&key2)
        .unwrap();

    let sender_listen_config = ListenConfig::Ipv4 {
        ip: sender_enr.ip4().unwrap(),
        port: sender_enr.udp4().unwrap(),
    };
    let sender_config = ConfigBuilder::new(sender_listen_config)
        .enable_packet_filter()
        .build();
    let (_exit_send, sender_send, _sender_recv) =
        Handler::spawn(arc_rw!(sender_enr.clone()), arc_rw!(key1), sender_config)
            .await
            .unwrap();

    let receiver_listen_config = ListenConfig::Ipv4 {
        ip: receiver_enr.ip4().unwrap(),
        port: receiver_enr.udp4().unwrap(),
    };
    let receiver_config = ConfigBuilder::new(receiver_listen_config)
        .enable_packet_filter()
        .build();
    let (_exit_recv, recv_send, mut receiver_recv) = Handler::spawn(
        arc_rw!(receiver_enr.clone()),
        arc_rw!(key2),
        receiver_config,
    )
    .await
    .unwrap();

    let send_message = Box::new(Request {
        id: RequestId(vec![1]),
        body: RequestBody::Ping { enr_seq: 1 },
    });

    let _ = sender_send.send(HandlerIn::Request(
        receiver_enr.into(),
        send_message.clone(),
    ));

    let receiver = async move {
        loop {
            if let Some(message) = receiver_recv.recv().await {
                match message {
                    HandlerOut::WhoAreYou(wru_ref) => {
                        let _ =
                            recv_send.send(HandlerIn::WhoAreYou(wru_ref, Some(sender_enr.clone())));
                    }
                    HandlerOut::Request(_, request) => {
                        assert_eq!(request, send_message);
                        return;
                    }
                    _ => {}
                }
            }
        }
    };

    tokio::select! {
        _ = receiver => {}
        _ = sleep(Duration::from_millis(500)) => {
            panic!("Test timed out");
        }
    }
}

#[tokio::test]
async fn handshake_resends_active_challenge() {
    init();

    let receiver_socket = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    let receiver_addr = receiver_socket.local_addr().unwrap();
    let sender_socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let sender_addr = sender_socket.local_addr().unwrap();

    let sender_key = CombinedKey::generate_secp256k1();
    let receiver_key = CombinedKey::generate_secp256k1();
    let sender_enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(sender_addr.port())
        .build(&sender_key)
        .unwrap();
    let receiver_enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(receiver_addr.port())
        .build(&receiver_key)
        .unwrap();

    let config = ConfigBuilder::new(ListenConfig::FromSockets {
        ipv4: Some(receiver_socket),
        ipv6: None,
    })
    .build();
    let (exit, receiver_send, mut receiver_recv) =
        Handler::spawn(arc_rw!(receiver_enr.clone()), arc_rw!(receiver_key), config)
            .await
            .unwrap();

    let first_nonce = [1; crate::packet::MESSAGE_NONCE_LENGTH];
    let mut first_challenge = None;
    let mut first_challenge_data = None;
    let mut first_id_nonce = None;

    for (request_id, message_nonce) in [
        (1, first_nonce),
        (2, [2; crate::packet::MESSAGE_NONCE_LENGTH]),
    ] {
        let ping = Packet::new_message(
            sender_enr.node_id(),
            message_nonce,
            ProtocolIdentity::default(),
            Request {
                id: RequestId(vec![request_id]),
                body: RequestBody::Ping { enr_seq: 1 },
            }
            .encode(),
        )
        .encode(&receiver_enr.node_id());
        sender_socket.send_to(&ping, receiver_addr).await.unwrap();

        let whoareyou_ref = match tokio::time::timeout(Duration::from_secs(2), receiver_recv.recv())
            .await
            .unwrap()
            .unwrap()
        {
            HandlerOut::WhoAreYou(whoareyou_ref) => whoareyou_ref,
            message => panic!("expected WHOAREYOU request, got {:?}", message),
        };
        assert_eq!(whoareyou_ref.0.socket_addr, sender_addr);
        assert_eq!(whoareyou_ref.1, message_nonce);
        receiver_send
            .send(HandlerIn::WhoAreYou(whoareyou_ref, None))
            .unwrap();

        let mut response = [0; crate::packet::MAX_PACKET_SIZE];
        let (response_len, _) = tokio::time::timeout(
            Duration::from_secs(2),
            sender_socket.recv_from(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let response = &response[..response_len];
        let (challenge, challenge_data) =
            Packet::decode(&sender_enr.node_id(), ProtocolIdentity::default(), response).unwrap();
        let PacketKind::WhoAreYou { id_nonce, .. } = challenge.header.kind else {
            panic!("expected WHOAREYOU packet, got {:?}", challenge.header.kind);
        };
        assert_eq!(challenge.header.message_nonce, first_nonce);

        if let Some(ref expected_challenge) = first_challenge {
            assert_eq!(response, expected_challenge);
            assert_eq!(Some(challenge_data), first_challenge_data);
            assert_eq!(Some(id_nonce), first_id_nonce);
        } else {
            first_challenge = Some(response.to_vec());
            first_challenge_data = Some(challenge_data);
            first_id_nonce = Some(id_nonce);
        }
    }

    exit.send(()).unwrap();
}

#[tokio::test]
// Tests sending multiple messages on an encrypted session
async fn multiple_messages() {
    init();
    let sender_port = 5002;
    let receiver_port = 5003;
    let ip = "127.0.0.1".parse().unwrap();
    let key1 = CombinedKey::generate_secp256k1();
    let key2 = CombinedKey::generate_secp256k1();

    let sender_enr = Enr::builder()
        .ip4(ip)
        .udp4(sender_port)
        .build(&key1)
        .unwrap();

    let receiver_enr = Enr::builder()
        .ip4(ip)
        .udp4(receiver_port)
        .build(&key2)
        .unwrap();

    // Build sender handler
    let (sender_exit, sender_send, mut sender_recv, mut handler) = {
        let sender_listen_config = ListenConfig::Ipv4 {
            ip: sender_enr.ip4().unwrap(),
            port: sender_enr.udp4().unwrap(),
        };
        let sender_config = ConfigBuilder::new(sender_listen_config).build();
        build_handler(sender_enr.clone(), key1, sender_config).await
    };
    let sender = async move {
        // Start sender handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    // Build receiver handler
    let (receiver_exit, receiver_send, mut receiver_recv, mut handler) = {
        let receiver_listen_config = ListenConfig::Ipv4 {
            ip: receiver_enr.ip4().unwrap(),
            port: receiver_enr.udp4().unwrap(),
        };
        let receiver_config = ConfigBuilder::new(receiver_listen_config).build();
        build_handler(receiver_enr.clone(), key2, receiver_config).await
    };
    let receiver = async move {
        // Start receiver handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    let send_message = Box::new(Request {
        id: RequestId(vec![1]),
        body: RequestBody::Ping { enr_seq: 1 },
    });

    // sender to send the first message then await for the session to be established
    let _ = sender_send.send(HandlerIn::Request(
        receiver_enr.clone().into(),
        send_message.clone(),
    ));

    let pong_response = Response {
        id: RequestId(vec![1]),
        body: ResponseBody::Pong {
            enr_seq: 1,
            ip: ip.into(),
            port: sender_port.try_into().unwrap(),
        },
    };

    let messages_to_send = 5usize;

    let mut message_count = 0usize;
    let recv_send_message = send_message.clone();

    let sender_ops = async move {
        let mut response_count = 0usize;
        loop {
            match sender_recv.recv().await {
                Some(HandlerOut::Established(_, _, _)) => {
                    // now the session is established, send the rest of the messages
                    for _ in 0..messages_to_send - 1 {
                        let _ = sender_send.send(HandlerIn::Request(
                            receiver_enr.clone().into(),
                            send_message.clone(),
                        ));
                    }
                }
                Some(HandlerOut::Response(_, _)) => {
                    response_count += 1;
                    if response_count == messages_to_send {
                        // Notify the handlers that the message exchange has been completed.
                        sender_exit.send(()).unwrap();
                        receiver_exit.send(()).unwrap();
                        return;
                    }
                }
                _ => continue,
            };
        }
    };

    let receiver_ops = async move {
        loop {
            match receiver_recv.recv().await {
                Some(HandlerOut::WhoAreYou(wru_ref)) => {
                    let _ =
                        receiver_send.send(HandlerIn::WhoAreYou(wru_ref, Some(sender_enr.clone())));
                }
                Some(HandlerOut::Request(addr, request)) => {
                    assert_eq!(request, recv_send_message);
                    message_count += 1;
                    // required to send a pong response to establish the session
                    let _ = receiver_send
                        .send(HandlerIn::Response(addr, Box::new(pong_response.clone())));
                    if message_count == messages_to_send {
                        return;
                    }
                }
                _ => {
                    continue;
                }
            }
        }
    };

    let sleep_future = sleep(Duration::from_millis(100));
    let message_exchange = async move {
        let _ = tokio::join!(sender, sender_ops, receiver, receiver_ops);
    };

    tokio::select! {
        _ = message_exchange => {}
        _ = sleep_future => {
            panic!("Test timed out");
        }
    }
}

fn create_node() -> Enr {
    let key = CombinedKey::generate_secp256k1();
    let ip = "127.0.0.1".parse().unwrap();
    let port = 8080 + rand::random::<u16>() % 1000;
    Enr::builder().ip4(ip).udp4(port).build(&key).unwrap()
}

fn create_req_call(node: &Enr) -> (RequestCall, NodeAddress) {
    let node_contact: NodeContact = node.clone().into();
    let packet = Packet::new_random(&node.node_id(), ProtocolIdentity::default());
    let id = HandlerReqId::Internal(RequestId::random());
    let request = RequestBody::Ping { enr_seq: 1 };
    let initiating_session = true;
    let node_addr = node_contact.node_address();
    let req = RequestCall::new(node_contact, packet, id, request, initiating_session);
    (req, node_addr)
}

#[tokio::test]
async fn test_active_requests_insert() {
    const EXPIRY: Duration = Duration::from_secs(5);
    let mut active_requests = ActiveRequests::new(EXPIRY);

    let node_1 = create_node();
    let node_2 = create_node();
    let (req_1, req_1_addr) = create_req_call(&node_1);
    let (req_2, req_2_addr) = create_req_call(&node_2);
    let (req_3, req_3_addr) = create_req_call(&node_2);

    // insert the pair and verify the mapping remains in sync
    active_requests.insert(req_1_addr, req_1);
    active_requests.check_invariant();
    active_requests.insert(req_2_addr, req_2);
    active_requests.check_invariant();
    active_requests.insert(req_3_addr, req_3);
    active_requests.check_invariant();
}

#[tokio::test]
async fn test_active_requests_remove_requests() {
    const EXPIRY: Duration = Duration::from_secs(5);
    let mut active_requests = ActiveRequests::new(EXPIRY);

    let node_1 = create_node();
    let node_2 = create_node();
    let (req_1, req_1_addr) = create_req_call(&node_1);
    let (req_2, req_2_addr) = create_req_call(&node_2);
    let (req_3, req_3_addr) = create_req_call(&node_2);
    active_requests.insert(req_1_addr.clone(), req_1);
    active_requests.insert(req_2_addr.clone(), req_2);
    active_requests.insert(req_3_addr.clone(), req_3);
    active_requests.check_invariant();
    let reqs = active_requests.remove_requests(&req_1_addr).unwrap();
    assert_eq!(reqs.len(), 1);
    active_requests.check_invariant();
    let reqs = active_requests.remove_requests(&req_2_addr).unwrap();
    assert_eq!(reqs.len(), 2);
    active_requests.check_invariant();
    assert!(active_requests.remove_requests(&req_3_addr).is_none());
}

#[tokio::test]
async fn test_active_requests_remove_request() {
    const EXPIRY: Duration = Duration::from_secs(5);
    let mut active_requests = ActiveRequests::new(EXPIRY);

    let node_1 = create_node();
    let node_2 = create_node();
    let (req_1, req_1_addr) = create_req_call(&node_1);
    let (req_2, req_2_addr) = create_req_call(&node_2);
    let (req_3, req_3_addr) = create_req_call(&node_2);
    let req_1_id = req_1.id().into();
    let req_2_id = req_2.id().into();
    let req_3_id = req_3.id().into();

    active_requests.insert(req_1_addr.clone(), req_1);
    active_requests.insert(req_2_addr.clone(), req_2);
    active_requests.insert(req_3_addr.clone(), req_3);
    active_requests.check_invariant();
    let req_id: RequestId = active_requests
        .remove_request(&req_1_addr, &req_1_id)
        .unwrap()
        .id()
        .into();
    assert_eq!(req_id, req_1_id);
    active_requests.check_invariant();
    let req_id: RequestId = active_requests
        .remove_request(&req_2_addr, &req_2_id)
        .unwrap()
        .id()
        .into();
    assert_eq!(req_id, req_2_id);
    active_requests.check_invariant();
    let req_id: RequestId = active_requests
        .remove_request(&req_3_addr, &req_3_id)
        .unwrap()
        .id()
        .into();
    assert_eq!(req_id, req_3_id);
    active_requests.check_invariant();
    assert!(
        active_requests
            .remove_request(&req_3_addr, &req_3_id)
            .is_none()
    );
}

#[tokio::test]
async fn test_active_requests_remove_by_nonce() {
    const EXPIRY: Duration = Duration::from_secs(5);
    let mut active_requests = ActiveRequests::new(EXPIRY);

    let node_1 = create_node();
    let node_2 = create_node();
    let (req_1, req_1_addr) = create_req_call(&node_1);
    let (req_2, req_2_addr) = create_req_call(&node_2);
    let (req_3, req_3_addr) = create_req_call(&node_2);
    let req_1_nonce = *req_1.packet().message_nonce();
    let req_2_nonce = *req_2.packet().message_nonce();
    let req_3_nonce = *req_3.packet().message_nonce();

    active_requests.insert(req_1_addr.clone(), req_1);
    active_requests.insert(req_2_addr.clone(), req_2);
    active_requests.insert(req_3_addr.clone(), req_3);
    active_requests.check_invariant();

    let req = active_requests.remove_by_nonce(&req_1_nonce).unwrap();
    assert_eq!(req.0, req_1_addr);
    active_requests.check_invariant();
    let req = active_requests.remove_by_nonce(&req_2_nonce).unwrap();
    assert_eq!(req.0, req_2_addr);
    active_requests.check_invariant();
    let req = active_requests.remove_by_nonce(&req_3_nonce).unwrap();
    assert_eq!(req.0, req_3_addr);
    active_requests.check_invariant();
    let random_nonce = rand::random();
    assert!(active_requests.remove_by_nonce(&random_nonce).is_none());
}

#[tokio::test]
async fn test_active_requests_update_packet() {
    const EXPIRY: Duration = Duration::from_secs(5);
    let mut active_requests = ActiveRequests::new(EXPIRY);

    let node_1 = create_node();
    let node_2 = create_node();
    let (req_1, req_1_addr) = create_req_call(&node_1);
    let (req_2, req_2_addr) = create_req_call(&node_2);
    let (req_3, req_3_addr) = create_req_call(&node_2);

    let old_nonce = *req_2.packet().message_nonce();
    active_requests.insert(req_1_addr, req_1);
    active_requests.insert(req_2_addr.clone(), req_2);
    active_requests.insert(req_3_addr, req_3);
    active_requests.check_invariant();

    let new_packet = Packet::new_random(&node_2.node_id(), ProtocolIdentity::default());
    let new_nonce = new_packet.message_nonce();
    active_requests.update_packet(old_nonce, new_packet.clone());
    active_requests.check_invariant();

    assert_eq!(2, active_requests.get(&req_2_addr).unwrap().len());
    assert!(active_requests.remove_by_nonce(&old_nonce).is_none());
    let (addr, req) = active_requests.remove_by_nonce(new_nonce).unwrap();
    assert_eq!(addr, req_2_addr);
    assert_eq!(req.packet(), &new_packet);
}

#[tokio::test]
async fn test_self_request_ipv4() {
    init();

    let key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(5004)
        .build(&key)
        .unwrap();
    let listen_config = ListenConfig::Ipv4 {
        ip: enr.ip4().unwrap(),
        port: enr.udp4().unwrap(),
    };
    let config = ConfigBuilder::new(listen_config)
        .enable_packet_filter()
        .build();

    let (_exit_send, send, mut recv) = Handler::spawn(arc_rw!(enr.clone()), arc_rw!(key), config)
        .await
        .unwrap();

    // self request (IPv4)
    let _ = send.send(HandlerIn::Request(
        NodeContact::try_from_enr(enr.clone(), IpMode::Ip4).unwrap(),
        Box::new(Request {
            id: RequestId(vec![1]),
            body: RequestBody::Ping { enr_seq: 1 },
        }),
    ));
    let handler_out = recv.recv().await;
    assert_eq!(
        Some(RequestFailed(RequestId(vec![1]), SelfRequest)),
        handler_out
    );
}

#[tokio::test]
async fn test_self_request_ipv6() {
    return_if_ipv6_is_not_supported!();

    init();

    let key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder()
        .ip6(Ipv6Addr::LOCALHOST)
        .udp6(5005)
        .build(&key)
        .unwrap();
    let listen_config = ListenConfig::Ipv6 {
        ip: enr.ip6().unwrap(),
        port: enr.udp6().unwrap(),
    };
    let config = ConfigBuilder::new(listen_config)
        .enable_packet_filter()
        .build();

    let (_exit_send, send, mut recv) = Handler::spawn(arc_rw!(enr.clone()), arc_rw!(key), config)
        .await
        .unwrap();

    // self request (IPv6)
    let _ = send.send(HandlerIn::Request(
        NodeContact::try_from_enr(enr, IpMode::Ip6).unwrap(),
        Box::new(Request {
            id: RequestId(vec![2]),
            body: RequestBody::Ping { enr_seq: 1 },
        }),
    ));
    let handler_out = recv.recv().await;
    assert_eq!(
        Some(RequestFailed(RequestId(vec![2]), SelfRequest)),
        handler_out
    );
}

// Tests replaying active requests.
//
// In this test, Receiver's session expires and Receiver returns WHOAREYOU.
// Sender then creates a new session and resend active requests.
//
// ```mermaid
// sequenceDiagram
//     participant Sender
//     participant Receiver
//     Note over Sender: Start discv5 server
//     Note over Receiver: Start discv5 server
//
//     Note over Sender,Receiver: Session established
//
//     rect rgb(100, 100, 0)
//     Note over Receiver: ** Session expired **
//     end
//
//     rect rgb(10, 10, 10)
//     Note left of Sender: Sender sends requests <br> **in parallel**.
//     par
//     Sender ->> Receiver: PING(id:2)
//     and
//     Sender -->> Receiver: PING(id:3)
//     and
//     Sender -->> Receiver: PING(id:4)
//     and
//     Sender -->> Receiver: PING(id:5)
//     end
//     end
//
//     Note over Receiver: Send WHOAREYOU<br>since the session has been expired
//     Receiver ->> Sender: WHOAREYOU
//
//     rect rgb(100, 100, 0)
//     Note over Receiver: Drop PING(id:2,3,4,5) request<br>since WHOAREYOU already sent.
//     end
//
//     Note over Sender: New session established with Receiver
//
//     Sender ->> Receiver: Handshake message (id:2)
//
//     Note over Receiver: New session established with Sender
//
//     rect rgb(10, 10, 10)
//     Note left of Sender: Handler::replay_active_requests()
//     Sender ->> Receiver: PING (id:3)
//     Sender ->> Receiver: PING (id:4)
//     Sender ->> Receiver: PING (id:5)
//     end
//
//     Receiver ->> Sender: PONG (id:2)
//     Receiver ->> Sender: PONG (id:3)
//     Receiver ->> Sender: PONG (id:4)
//     Receiver ->> Sender: PONG (id:5)
// ```
#[tokio::test]
async fn test_replay_active_requests() {
    init();
    let sender_port = 5006;
    let receiver_port = 5007;
    let ip = "127.0.0.1".parse().unwrap();
    let key1 = CombinedKey::generate_secp256k1();
    let key2 = CombinedKey::generate_secp256k1();

    let sender_enr = Enr::builder()
        .ip4(ip)
        .udp4(sender_port)
        .build(&key1)
        .unwrap();

    let receiver_enr = Enr::builder()
        .ip4(ip)
        .udp4(receiver_port)
        .build(&key2)
        .unwrap();

    // Build sender handler
    let (sender_exit, sender_send, mut sender_recv, mut handler) = {
        let sender_listen_config = ListenConfig::Ipv4 {
            ip: sender_enr.ip4().unwrap(),
            port: sender_enr.udp4().unwrap(),
        };
        let sender_config = ConfigBuilder::new(sender_listen_config).build();
        build_handler(sender_enr.clone(), key1, sender_config).await
    };
    let sender = async move {
        // Start sender handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    // Build receiver handler
    // Shorten receiver's timeout to reproduce session expired.
    let receiver_session_timeout = Duration::from_secs(1);
    let (receiver_exit, receiver_send, mut receiver_recv, mut handler) = {
        let receiver_listen_config = ListenConfig::Ipv4 {
            ip: receiver_enr.ip4().unwrap(),
            port: receiver_enr.udp4().unwrap(),
        };
        let receiver_config = ConfigBuilder::new(receiver_listen_config)
            .session_timeout(receiver_session_timeout)
            .build();
        build_handler(receiver_enr.clone(), key2, receiver_config).await
    };
    let receiver = async move {
        // Start receiver handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    let messages_to_send = 5usize;

    let sender_ops = async move {
        let mut response_count = 0usize;
        let mut expected_request_ids = HashSet::new();
        expected_request_ids.insert(RequestId(vec![1]));

        // sender to send the first message then await for the session to be established
        let _ = sender_send.send(HandlerIn::Request(
            receiver_enr.clone().into(),
            Box::new(Request {
                id: RequestId(vec![1]),
                body: RequestBody::Ping { enr_seq: 1 },
            }),
        ));

        match sender_recv.recv().await {
            Some(HandlerOut::Established(_, _, _)) => {
                // Sleep until receiver's session expired.
                tokio::time::sleep(receiver_session_timeout.add(Duration::from_millis(500))).await;
                // send the rest of the messages
                for req_id in 2..=messages_to_send {
                    let request_id = RequestId(vec![req_id as u8]);
                    expected_request_ids.insert(request_id.clone());
                    let _ = sender_send.send(HandlerIn::Request(
                        receiver_enr.clone().into(),
                        Box::new(Request {
                            id: request_id,
                            body: RequestBody::Ping { enr_seq: 1 },
                        }),
                    ));
                }
            }
            handler_out => panic!("Unexpected message: {:?}", handler_out),
        }

        let mut session_reestablished = false;
        loop {
            match sender_recv.recv().await {
                Some(HandlerOut::Response(_, response)) => {
                    assert!(expected_request_ids.remove(&response.id));
                    response_count += 1;
                    if response_count == messages_to_send {
                        // Notify the handlers that the message exchange has been completed.
                        assert!(expected_request_ids.is_empty());
                        // The receiver's session expired, so the session was re-established.
                        assert!(session_reestablished);

                        sender_exit.send(()).unwrap();
                        receiver_exit.send(()).unwrap();
                        return;
                    }
                }
                // The receiver no longer had a valid session and answered our request with a
                // WHOAREYOU, which re-establishes the session.
                Some(HandlerOut::Established(_, _, direction)) => {
                    assert_eq!(direction, ConnectionDirection::Incoming);
                    assert!(!session_reestablished);
                    session_reestablished = true;
                }
                _ => continue,
            };
        }
    };

    let receiver_ops = async move {
        let sender_address = NodeAddress {
            socket_addr: sender_enr.udp4_socket().unwrap().into(),
            node_id: sender_enr.node_id(),
        };
        let mut message_count = 0usize;
        let mut established_count = 0usize;
        let mut session_expired = false;
        loop {
            match receiver_recv.recv().await {
                Some(HandlerOut::WhoAreYou(wru_ref)) => {
                    receiver_send
                        .send(HandlerIn::WhoAreYou(wru_ref, Some(sender_enr.clone())))
                        .unwrap();
                }
                Some(HandlerOut::Established(_, _, _)) => {
                    established_count += 1;
                    // The expiry of the old session must be reported before the new session is
                    // reported as established. Otherwise the application sees the expiry last
                    // and concludes that there is no session.
                    assert_eq!(session_expired, established_count == 2);
                }
                Some(HandlerOut::ExpiredSessions(expired_sessions)) => {
                    assert_eq!(expired_sessions, vec![sender_address.clone()]);
                    assert!(!session_expired);
                    assert_eq!(established_count, 1);
                    session_expired = true;
                }
                Some(HandlerOut::Request(addr, request)) => {
                    assert!(matches!(request.body, RequestBody::Ping { .. }));
                    let pong_response = Response {
                        id: request.id,
                        body: ResponseBody::Pong {
                            enr_seq: 1,
                            ip: ip.into(),
                            port: NonZeroU16::new(sender_port).unwrap(),
                        },
                    };
                    receiver_send
                        .send(HandlerIn::Response(addr, Box::new(pong_response)))
                        .unwrap();
                    message_count += 1;
                    if message_count == messages_to_send {
                        assert!(session_expired);
                        assert_eq!(established_count, 2);
                        return;
                    }
                }
                _ => {
                    continue;
                }
            }
        }
    };

    let sleep_future = sleep(Duration::from_secs(5));
    let message_exchange = async move {
        let _ = tokio::join!(sender, sender_ops, receiver, receiver_ops);
    };

    tokio::select! {
        _ = message_exchange => {}
        _ = sleep_future => {
            panic!("Test timed out");
        }
    }
}

// Tests sending pending requests.
//
// Sender attempts to send multiple requests in parallel, but due to the absence of a session, only
// one of the requests from Sender is sent and others are inserted into `pending_requests`.
// The pending requests are sent once a session is established.
//
// ```mermaid
// sequenceDiagram
//     participant Sender
//     participant Receiver
//
//     Note over Sender: No session with Receiver
//
//     rect rgb(10, 10, 10)
//     Note left of Sender: Sender attempts to send multiple requests in parallel <br> but no session with Receiver.<br> So Sender sends a random packet for the first request, <br>and the rest of the requests are inserted into pending_requests.
//     par
//     Sender ->> Receiver: Random packet (id:1)
//     Note over Sender: Insert the request into `active_requests`
//     and
//     Note over Sender: Insert Request(id:2) into *pending_requests*
//     and
//     Note over Sender: Insert Request(id:3) into *pending_requests*
//     end
//     end
//
//     Receiver ->> Sender: WHOAREYOU (id:1)
//
//     Note over Sender: New session established with Receiver
//
//     rect rgb(0, 100, 0)
//     Note over Sender: Send pending requests since a session has been established.
//     Sender ->> Receiver: Request (id:2)
//     Sender ->> Receiver: Request (id:3)
//     end
//
//     Sender ->> Receiver: Handshake message (id:1)
//
//     Note over Receiver: New session established with Sender
//
//     Receiver ->> Sender: Response (id:2)
//     Receiver ->> Sender: Response (id:3)
//     Receiver ->> Sender: Response (id:1)
//
//     Note over Sender: The request (id:2) completed.
//     Note over Sender: The request (id:3) completed.
//     Note over Sender: The request (id:1) completed.
// ```
#[tokio::test]
async fn test_send_pending_request() {
    init();
    let sender_port = 5008;
    let receiver_port = 5009;
    let ip = "127.0.0.1".parse().unwrap();
    let key1 = CombinedKey::generate_secp256k1();
    let key2 = CombinedKey::generate_secp256k1();

    let sender_enr = Enr::builder()
        .ip4(ip)
        .udp4(sender_port)
        .build(&key1)
        .unwrap();

    let receiver_enr = Enr::builder()
        .ip4(ip)
        .udp4(receiver_port)
        .build(&key2)
        .unwrap();

    // Build sender handler
    let (sender_exit, sender_send, mut sender_recv, mut handler) = {
        let sender_listen_config = ListenConfig::Ipv4 {
            ip: sender_enr.ip4().unwrap(),
            port: sender_enr.udp4().unwrap(),
        };
        let sender_config = ConfigBuilder::new(sender_listen_config).build();
        build_handler(sender_enr.clone(), key1, sender_config).await
    };
    let sender = async move {
        // Start sender handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    // Build receiver handler
    // Shorten receiver's timeout to reproduce session expired.
    let receiver_session_timeout = Duration::from_secs(1);
    let (receiver_exit, receiver_send, mut receiver_recv, mut handler) = {
        let receiver_listen_config = ListenConfig::Ipv4 {
            ip: receiver_enr.ip4().unwrap(),
            port: receiver_enr.udp4().unwrap(),
        };
        let receiver_config = ConfigBuilder::new(receiver_listen_config)
            .session_timeout(receiver_session_timeout)
            .build();
        build_handler(receiver_enr.clone(), key2, receiver_config).await
    };
    let receiver = async move {
        // Start receiver handler.
        handler.start().await;
        // After the handler has been terminated test the handler's states.
        assert!(handler.pending_requests.is_empty());
        assert_eq!(0, handler.active_requests.count().await);
        assert!(handler.active_challenges.is_empty());
        assert!(handler.filter_expected_responses.read().is_empty());
    };

    let messages_to_send = 3usize;

    let sender_ops = async move {
        let mut response_count = 0usize;
        let mut expected_request_ids = HashSet::new();

        // send requests
        for req_id in 1..=messages_to_send {
            let request_id = RequestId(vec![req_id as u8]);
            expected_request_ids.insert(request_id.clone());
            let _ = sender_send.send(HandlerIn::Request(
                receiver_enr.clone().into(),
                Box::new(Request {
                    id: request_id,
                    body: RequestBody::Ping { enr_seq: 1 },
                }),
            ));
        }

        loop {
            match sender_recv.recv().await {
                Some(HandlerOut::Response(_, response)) => {
                    assert!(expected_request_ids.remove(&response.id));
                    response_count += 1;
                    if response_count == messages_to_send {
                        // Notify the handlers that the message exchange has been completed.
                        assert!(expected_request_ids.is_empty());
                        sender_exit.send(()).unwrap();
                        receiver_exit.send(()).unwrap();
                        return;
                    }
                }
                _ => continue,
            };
        }
    };

    let receiver_ops = async move {
        let mut message_count = 0usize;
        loop {
            match receiver_recv.recv().await {
                Some(HandlerOut::WhoAreYou(wru_ref)) => {
                    receiver_send
                        .send(HandlerIn::WhoAreYou(wru_ref, Some(sender_enr.clone())))
                        .unwrap();
                }
                Some(HandlerOut::Request(addr, request)) => {
                    assert!(matches!(request.body, RequestBody::Ping { .. }));
                    let pong_response = Response {
                        id: request.id,
                        body: ResponseBody::Pong {
                            enr_seq: 1,
                            ip: ip.into(),
                            port: NonZeroU16::new(sender_port).unwrap(),
                        },
                    };
                    receiver_send
                        .send(HandlerIn::Response(addr, Box::new(pong_response)))
                        .unwrap();
                    message_count += 1;
                    if message_count == messages_to_send {
                        return;
                    }
                }
                _ => {
                    continue;
                }
            }
        }
    };

    let sleep_future = sleep(Duration::from_secs(5));
    let message_exchange = async move {
        let _ = tokio::join!(sender, sender_ops, receiver, receiver_ops);
    };

    tokio::select! {
        _ = message_exchange => {}
        _ = sleep_future => {
            panic!("Test timed out");
        }
    }
}

#[tokio::test]
async fn test_failed_handshake_removes_expected_response() {
    init();

    let ip = Ipv4Addr::LOCALHOST;
    let key = CombinedKey::generate_secp256k1();
    let local_enr = Enr::builder().ip4(ip).udp4(0).build(&key).unwrap();
    let config = ConfigBuilder::new(ListenConfig::Ipv4 { ip, port: 0 })
        .enable_packet_filter()
        .build();
    let (_exit, _send, _recv, mut handler) = build_handler(local_enr, key, config).await;

    let remote_key = CombinedKey::generate_secp256k1();
    let remote_enr = Enr::builder()
        .ip4(ip)
        .udp4(5010)
        .build(&remote_key)
        .unwrap();
    let node_address = NodeAddress {
        socket_addr: (ip, 5010).into(),
        node_id: remote_enr.node_id(),
    };

    handler
        .send_challenge(WhoAreYouRef(node_address.clone(), [0u8; 12]), None)
        .await;
    assert_eq!(handler.active_challenges.len(), 1);
    assert_eq!(
        handler
            .filter_expected_responses
            .read()
            .get(&node_address.socket_addr),
        Some(&1)
    );

    // Handshake with no ENR on either side fails with SessionNotEstablished.
    handler
        .handle_auth_message(node_address.clone(), [0u8; 12], &[], &[], None, &[], &[])
        .await;

    assert!(handler.active_challenges.is_empty());
    assert!(handler.filter_expected_responses.read().is_empty());
}

#[tokio::test]
async fn test_invalid_challenge_signature_does_not_reset_expiry() {
    init();

    let ip = Ipv4Addr::LOCALHOST;
    let key = CombinedKey::generate_secp256k1();
    let local_enr = Enr::builder().ip4(ip).udp4(0).build(&key).unwrap();
    let config = ConfigBuilder::new(ListenConfig::Ipv4 { ip, port: 0 })
        .request_timeout(Duration::from_millis(200))
        .enable_packet_filter()
        .build();
    let (_exit, _send, _recv, mut handler) = build_handler(local_enr, key, config).await;

    let remote_key = CombinedKey::generate_secp256k1();
    let remote_enr = Enr::builder()
        .ip4(ip)
        .udp4(5011)
        .build(&remote_key)
        .unwrap();
    let node_address = NodeAddress {
        socket_addr: (ip, 5011).into(),
        node_id: remote_enr.node_id(),
    };

    handler
        .send_challenge(WhoAreYouRef(node_address.clone(), [0u8; 12]), None)
        .await;
    assert_eq!(handler.active_challenges.len(), 1);
    assert_eq!(
        handler
            .filter_expected_responses
            .read()
            .get(&node_address.socket_addr),
        Some(&1)
    );

    // Repeated invalid-signature handshakes must not reset the challenge timeout.
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.tick().await;
    let deadline = sleep(Duration::from_millis(600));
    tokio::pin!(deadline);

    let expired = loop {
        tokio::select! {
            Some(Ok((expired_addr, _))) = handler.active_challenges.next() => {
                handler.remove_expected_response(expired_addr.socket_addr);
                break true;
            }
            _ = tick.tick() => {
                handler
                    .handle_auth_message(
                        node_address.clone(),
                        [0u8; 12],
                        &[0u8; 64],
                        &[0u8; 33],
                        Some(remote_enr.clone()),
                        &[],
                        &[],
                    )
                    .await;
            }
            _ = &mut deadline => {
                break false;
            }
        }
    };

    assert!(expired, "challenge expiry was reset by invalid signatures");
    assert!(handler.active_challenges.is_empty());
    assert!(handler.filter_expected_responses.read().is_empty());
}

// Tests that the expiry of a session is reported before the session that replaces it is reported
// as established, when we are the node that initiates the new handshake.
#[tokio::test]
async fn test_expired_session_reported_before_outgoing_session_established() {
    init();

    let ip = Ipv4Addr::LOCALHOST;
    let key = CombinedKey::generate_secp256k1();
    let local_enr = Enr::builder().ip4(ip).udp4(0).build(&key).unwrap();
    let session_timeout = Duration::from_millis(100);
    let config = ConfigBuilder::new(ListenConfig::Ipv4 { ip, port: 0 })
        .session_timeout(session_timeout)
        .build();
    let (_exit, _send, mut recv, mut handler) = build_handler(local_enr, key, config).await;

    let remote_key = CombinedKey::generate_secp256k1();
    let remote_enr = Enr::builder()
        .ip4(ip)
        .udp4(5012)
        .build(&remote_key)
        .unwrap();
    let node_address = NodeAddress {
        socket_addr: (ip, 5012).into(),
        node_id: remote_enr.node_id(),
    };

    // Sends a request that initiates a session, then handles the WHOAREYOU the remote would
    // answer with, which establishes the session.
    async fn handshake(
        handler: &mut Handler,
        remote_enr: &Enr,
        node_address: &NodeAddress,
        id: u8,
    ) {
        handler
            .send_request(
                remote_enr.clone().into(),
                HandlerReqId::External(RequestId(vec![id])),
                RequestBody::Ping { enr_seq: 1 },
            )
            .await
            .unwrap();
        let request_nonce = *handler
            .active_requests
            .get(node_address)
            .unwrap()
            .iter()
            .find(|request_call| request_call.initiating_session())
            .expect("The request must initiate a session")
            .packet()
            .message_nonce();

        let whoareyou =
            Packet::new_whoareyou(request_nonce, rand::random(), handler.protocol_identity, 1);
        let challenge_data = ChallengeData::try_from(whoareyou.authenticated_data().as_slice())
            .expect("Must be the correct challenge size");
        handler
            .handle_challenge(node_address.socket_addr, request_nonce, 1, challenge_data)
            .await;
    }

    handshake(&mut handler, &remote_enr, &node_address, 1).await;
    assert!(matches!(
        recv.try_recv(),
        Ok(HandlerOut::Established(_, _, ConnectionDirection::Outgoing))
    ));
    assert!(recv.try_recv().is_err());

    // Let the session expire. The next request finds no session and initiates a new one.
    sleep(session_timeout.add(Duration::from_millis(50))).await;
    handshake(&mut handler, &remote_enr, &node_address, 2).await;

    match recv.try_recv() {
        Ok(HandlerOut::ExpiredSessions(expired_sessions)) => {
            assert_eq!(expired_sessions, vec![node_address]);
        }
        handler_out => panic!("Unexpected message: {:?}", handler_out),
    }
    assert!(matches!(
        recv.try_recv(),
        Ok(HandlerOut::Established(_, _, ConnectionDirection::Outgoing))
    ));
    assert!(recv.try_recv().is_err());
}

/// Tests that a handshake only establishes a session if it is signed by the key of the node it
/// claims to be from, regardless of the ENR sent along with it.
#[test]
fn handshake_must_be_signed_by_claimed_node() {
    let protocol_identity = ProtocolIdentity::default();
    let key = |byte: u8| CombinedKey::secp256k1_from_bytes(&mut [byte; 32]).unwrap();
    let enr = |byte: u8, seq: u64| {
        let mut enr = Enr::builder()
            .ip4(Ipv4Addr::new(192, 0, 2, byte))
            .udp4(9000)
            .build(&key(byte))
            .unwrap();
        enr.set_seq(seq, &key(byte)).unwrap();
        enr
    };

    const LOCAL: u8 = 1;
    const NODE: u8 = 2;
    const OTHER: u8 = 3;
    let local_id = enr(LOCAL, 1).node_id();
    let node_id = enr(NODE, 1).node_id();

    // Responds to a challenge in the name of `node_id`, signed by the given key and with the
    // given ENR sent along. Returns the node id and sequence number of the ENR of the established
    // session.
    let handshake = |signed_by: u8, sent_enr: Option<Enr>, known_enr: Option<Enr>| {
        let packet = Packet::new_whoareyou(rand::random(), rand::random(), protocol_identity, 0);
        let data = ChallengeData::try_from(packet.authenticated_data().as_slice()).unwrap();
        let challenge = Challenge {
            packet,
            data,
            remote_enr: known_enr,
        };

        let (response, _) = Session::encrypt_with_header(
            &enr(LOCAL, 1).into(),
            arc_rw!(key(signed_by)),
            sent_enr,
            &node_id,
            protocol_identity,
            &challenge.data,
            b"message",
        )
        .unwrap();
        let PacketKind::Handshake {
            id_nonce_sig,
            ephem_pubkey,
            enr_record,
            ..
        } = response.header.kind
        else {
            panic!("Expected a handshake packet");
        };

        Session::establish_from_challenge(
            arc_rw!(key(LOCAL)),
            &local_id,
            &node_id,
            &challenge,
            &id_nonce_sig,
            &ephem_pubkey,
            enr_record,
        )
        .map(|(_session, enr)| (enr.node_id(), enr.seq()))
    };

    // The node itself, with or without us knowing its ENR, or an outdated one.
    assert_eq!(
        handshake(NODE, Some(enr(NODE, 1)), None).unwrap(),
        (node_id, 1)
    );
    assert_eq!(
        handshake(NODE, None, Some(enr(NODE, 1))).unwrap(),
        (node_id, 1)
    );
    assert_eq!(
        handshake(NODE, Some(enr(NODE, 2)), Some(enr(NODE, 1))).unwrap(),
        (node_id, 2)
    );

    // Another node, sending the ENR that matches its key. The ENR being newer than the one we
    // know of the node must not make us use its key.
    for known_enr in [None, Some(enr(NODE, 1)), Some(enr(NODE, 3))] {
        let result = handshake(OTHER, Some(enr(OTHER, 2)), known_enr);
        assert!(matches!(result, Err(ChallengeError::InvalidSignature)));
    }
    let result = handshake(OTHER, None, Some(enr(NODE, 1)));
    assert!(matches!(result, Err(ChallengeError::InvalidSignature)));
}

/// Tests that nobody can act in the name of another node by completing the handshake with a key
/// of their own, sending the ENR for that key along. In particular, the other node must not be
/// reported as having an unverifiable ENR, which removes it from the routing table.
#[tokio::test]
async fn handshake_with_enr_of_another_node_is_rejected() {
    init();

    let protocol_identity = ProtocolIdentity::default();
    let wait = Duration::from_secs(5);

    // The node under attack.
    let key = CombinedKey::generate_secp256k1();
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let socket_addr = socket.local_addr().unwrap();
    let enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(socket_addr.port())
        .build(&key)
        .unwrap();
    let node_id = enr.node_id();
    let config = ConfigBuilder::new(ListenConfig::FromSockets {
        ipv4: Some(Arc::new(socket)),
        ipv6: None,
    })
    .build();
    let (_exit, handler_send, mut handler_recv) =
        Handler::spawn(arc_rw!(enr.clone()), arc_rw!(key), config)
            .await
            .unwrap();

    // The node that the attacker claims to be, which the node under attack knows.
    let victim_enr = Enr::builder()
        .ip4(Ipv4Addr::new(192, 0, 2, 1))
        .udp4(9000)
        .build(&CombinedKey::generate_secp256k1())
        .unwrap();
    let victim_id = victim_enr.node_id();

    // The attacker. Its ENR is newer than the one of the victim.
    let attacker_key = CombinedKey::generate_secp256k1();
    let attacker_socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut attacker_enr = Enr::builder()
        .ip4(Ipv4Addr::LOCALHOST)
        .udp4(attacker_socket.local_addr().unwrap().port())
        .build(&attacker_key)
        .unwrap();
    attacker_enr
        .set_seq(victim_enr.seq() + 1, &attacker_key)
        .unwrap();

    // The attacker sends a packet that claims to be from the victim, and is challenged.
    let packet = Packet::new_random(&victim_id, protocol_identity).encode(&node_id);
    attacker_socket.send_to(&packet, socket_addr).await.unwrap();
    let wru_ref = loop {
        let event = tokio::time::timeout(wait, handler_recv.recv()).await;
        if let Some(HandlerOut::WhoAreYou(wru_ref)) = event.expect("Expected a WHOAREYOU request") {
            break wru_ref;
        }
    };
    handler_send
        .send(HandlerIn::WhoAreYou(wru_ref, Some(victim_enr)))
        .unwrap();

    // It responds to the challenge with a handshake signed by its own key.
    let mut buffer = [0; 1280];
    let (length, _) = tokio::time::timeout(wait, attacker_socket.recv_from(&mut buffer))
        .await
        .expect("Expected a WHOAREYOU packet")
        .unwrap();
    let (_, challenge_data) =
        Packet::decode(&victim_id, protocol_identity, &buffer[..length]).unwrap();
    let challenge_data = ChallengeData::try_from(challenge_data.as_slice()).unwrap();
    let request = Request {
        id: RequestId(vec![1]),
        body: RequestBody::Ping { enr_seq: 1 },
    };
    let (handshake, _) = Session::encrypt_with_header(
        &enr.into(),
        arc_rw!(attacker_key),
        Some(attacker_enr),
        &victim_id,
        protocol_identity,
        &challenge_data,
        &request.encode(),
    )
    .unwrap();
    attacker_socket
        .send_to(&handshake.encode(&node_id), socket_addr)
        .await
        .unwrap();

    // The handshake is ignored: the victim is not reported, and the request is not handled.
    let events = async {
        while let Some(event) = handler_recv.recv().await {
            match event {
                HandlerOut::UnverifiableEnr { .. }
                | HandlerOut::Established(..)
                | HandlerOut::Request(..) => panic!("Unexpected event: {event:?}"),
                _ => {}
            }
        }
    };
    tokio::select! {
        _ = events => {}
        _ = sleep(Duration::from_millis(500)) => {}
    }
}
