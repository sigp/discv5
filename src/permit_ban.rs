use crate::node_info::NodeAddress;
use enr::NodeId;
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    hash::Hash,
    net::IpAddr,
    time::Instant,
};

#[derive(Debug, Clone, Default)]
pub struct PermitBanList {
    /// A set of IPs which pass all filters.
    pub permit_ips: HashSet<IpAddr>,
    /// A set of IPs whose packets get dropped instantly.
    pub ban_ips: HashMap<IpAddr, Option<Instant>>,
    /// A set of NodeIds which pass all filters.
    pub permit_nodes: HashSet<NodeId>,
    /// A set of NodeIds whose packets get dropped instantly.
    pub ban_nodes: HashMap<NodeId, Option<Instant>>,
}

impl PermitBanList {
    /// Bans the node id as well as the IP of the address until `time_to_unban`, or permanently if
    /// it is `None`.
    ///
    /// A ban that is already in place is never shortened: it is only replaced if it expires
    /// earlier than the new one.
    pub fn ban(&mut self, node_address: NodeAddress, time_to_unban: Option<Instant>) {
        extend_ban(
            &mut self.ban_ips,
            node_address.socket_addr.ip(),
            time_to_unban,
        );
        extend_ban(&mut self.ban_nodes, node_address.node_id, time_to_unban);
    }
}

/// Bans `key` until `time_to_unban`, unless it is already banned for longer. `None` is a permanent
/// ban.
fn extend_ban<K: Hash + Eq>(
    bans: &mut HashMap<K, Option<Instant>>,
    key: K,
    time_to_unban: Option<Instant>,
) {
    match bans.entry(key) {
        Entry::Occupied(mut entry) => {
            let current = entry.get_mut();
            *current = match (*current, time_to_unban) {
                (Some(current), Some(new)) => Some(current.max(new)),
                // At least one of them is permanent.
                _ => None,
            };
        }
        Entry::Vacant(entry) => {
            entry.insert(time_to_unban);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn node_address() -> NodeAddress {
        NodeAddress::new("192.0.2.1:9000".parse().unwrap(), NodeId::random())
    }

    /// The expiry of the bans of the node's IP and node id, which are expected to be equal.
    fn ban_of(list: &PermitBanList, node_address: &NodeAddress) -> Option<Instant> {
        let ip_ban = list.ban_ips[&node_address.socket_addr.ip()];
        assert_eq!(ip_ban, list.ban_nodes[&node_address.node_id]);
        ip_ban
    }

    #[test]
    fn ban_does_not_shorten_permanent_ban() {
        let mut list = PermitBanList::default();
        let node_address = node_address();
        list.ban(node_address.clone(), None);

        list.ban(node_address.clone(), Some(Instant::now()));
        assert_eq!(ban_of(&list, &node_address), None);
    }

    #[test]
    fn ban_does_not_shorten_longer_ban() {
        let mut list = PermitBanList::default();
        let node_address = node_address();
        let later = Instant::now() + Duration::from_secs(3600);
        list.ban(node_address.clone(), Some(later));

        list.ban(node_address.clone(), Some(Instant::now()));
        assert_eq!(ban_of(&list, &node_address), Some(later));
    }

    #[test]
    fn ban_extends_shorter_ban() {
        let mut list = PermitBanList::default();
        let node_address = node_address();
        let later = Instant::now() + Duration::from_secs(3600);
        list.ban(node_address.clone(), Some(Instant::now()));

        list.ban(node_address.clone(), Some(later));
        assert_eq!(ban_of(&list, &node_address), Some(later));

        list.ban(node_address.clone(), None);
        assert_eq!(ban_of(&list, &node_address), None);
    }

    #[test]
    fn ban_keeps_bans_apart() {
        // The node id is banned permanently, while the IP is not banned at all.
        let mut list = PermitBanList::default();
        let node_address = node_address();
        list.ban_nodes.insert(node_address.node_id, None);

        let expiry = Instant::now() + Duration::from_secs(3600);
        list.ban(node_address.clone(), Some(expiry));
        assert_eq!(list.ban_nodes[&node_address.node_id], None);
        assert_eq!(list.ban_ips[&node_address.socket_addr.ip()], Some(expiry));
    }
}
