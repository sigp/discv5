//! Provides a trait that can be implemented to apply a filter to a table or bucket.

use crate::Enr;
use std::net::{Ipv4Addr, Ipv6Addr};

pub trait Filter<TVal: Eq>: FilterClone<TVal> + Send + Sync {
    fn filter(
        &self,
        value_to_be_inserted: &TVal,
        other_vals: &mut dyn Iterator<Item = &TVal>,
    ) -> bool;
}

/// Allow the trait objects to be cloneable.
pub trait FilterClone<TVal: Eq> {
    fn clone_box(&self) -> Box<dyn Filter<TVal>>;
}

impl<T, TVal: Eq> FilterClone<TVal> for T
where
    T: 'static + Filter<TVal> + Clone,
{
    fn clone_box(&self) -> Box<dyn Filter<TVal>> {
        Box::new(self.clone())
    }
}

impl<TVal: Eq> Clone for Box<dyn Filter<TVal>> {
    fn clone(&self) -> Box<dyn Filter<TVal>> {
        self.clone_box()
    }
}

// Implementation of an IP filter for buckets and for tables

/// Number of permitted nodes in the same subnet per table.
const MAX_NODES_PER_SUBNET_TABLE: usize = 10;
/// The number of nodes permitted in the same subnet per bucket.
const MAX_NODES_PER_SUBNET_BUCKET: usize = 2;
/// Number of leading bytes of an IPv4 address that identify its subnet (/24).
const IPV4_SUBNET_BYTES: usize = 3;
/// Number of leading bytes of an IPv6 address that identify its subnet (/48), the usual
/// allocation for a single site.
const IPV6_SUBNET_BYTES: usize = 6;

#[derive(Clone)]
pub(crate) struct IpTableFilter;

impl Filter<Enr> for IpTableFilter {
    fn filter(
        &self,
        value_to_be_inserted: &Enr,
        other_vals: &mut dyn Iterator<Item = &Enr>,
    ) -> bool {
        ip_filter(value_to_be_inserted, other_vals, MAX_NODES_PER_SUBNET_TABLE)
    }
}

#[derive(Clone)]
pub(crate) struct IpBucketFilter;

impl Filter<Enr> for IpBucketFilter {
    fn filter(
        &self,
        value_to_be_inserted: &Enr,
        other_vals: &mut dyn Iterator<Item = &Enr>,
    ) -> bool {
        ip_filter(
            value_to_be_inserted,
            other_vals,
            MAX_NODES_PER_SUBNET_BUCKET,
        )
    }
}

/// The subnet an ENR address belongs to: a /24 for IPv4 and a /48 for IPv6.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Subnet {
    V4([u8; IPV4_SUBNET_BYTES]),
    V6([u8; IPV6_SUBNET_BYTES]),
}

impl Subnet {
    fn from_ipv4(ip: Ipv4Addr) -> Self {
        let mut prefix = [0; IPV4_SUBNET_BYTES];
        prefix.copy_from_slice(&ip.octets()[..IPV4_SUBNET_BYTES]);
        Self::V4(prefix)
    }

    /// IPv4-mapped addresses are grouped with their IPv4 subnet.
    fn from_ipv6(ip: Ipv6Addr) -> Self {
        if let Some(ip) = ip.to_ipv4_mapped() {
            return Self::from_ipv4(ip);
        }
        let mut prefix = [0; IPV6_SUBNET_BYTES];
        prefix.copy_from_slice(&ip.octets()[..IPV6_SUBNET_BYTES]);
        Self::V6(prefix)
    }
}

/// Returns the distinct subnets of the IPv4 and IPv6 addresses of an ENR.
fn subnets(enr: &Enr) -> [Option<Subnet>; 2] {
    let v4 = enr.ip4().map(Subnet::from_ipv4);
    let v6 = enr
        .ip6()
        .map(Subnet::from_ipv6)
        .filter(|v6| Some(*v6) != v4);
    [v4, v6]
}

/// Rejects a node if any of its subnets already holds `limit` other nodes.
fn ip_filter(
    value_to_be_inserted: &Enr,
    other_vals: &mut dyn Iterator<Item = &Enr>,
    limit: usize,
) -> bool {
    let subnets_to_insert = subnets(value_to_be_inserted);
    if subnets_to_insert.iter().all(Option::is_none) {
        // No IP, so no restrictions
        return true;
    }
    let mut counts = [0; 2];
    for enr in other_vals {
        // Ignore duplicates
        if enr == value_to_be_inserted {
            continue;
        }
        for other in subnets(enr).into_iter().flatten() {
            for (subnet, count) in subnets_to_insert.iter().zip(&mut counts) {
                if *subnet == Some(other) {
                    *count += 1;
                    if *count >= limit {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use enr::CombinedKey;

    fn enr_v6(ip: &str) -> Enr {
        let key = CombinedKey::generate_secp256k1();
        Enr::builder()
            .ip6(ip.parse().unwrap())
            .udp6(9000)
            .build(&key)
            .unwrap()
    }

    #[test]
    fn ipv6_nodes_in_the_same_48_are_limited() {
        let others = [enr_v6("2001:db8:1:1::1"), enr_v6("2001:db8:1:2::1")];
        let same_subnet = enr_v6("2001:db8:1:3::1");
        let other_subnet = enr_v6("2001:db8:2::1");

        assert!(!ip_filter(&same_subnet, &mut others.iter(), 2));
        assert!(ip_filter(&same_subnet, &mut others.iter(), 3));
        assert!(ip_filter(&other_subnet, &mut others.iter(), 2));
    }

    #[test]
    fn ipv4_mapped_ipv6_nodes_share_the_ipv4_subnet() {
        let key = CombinedKey::generate_secp256k1();
        let ipv4 = Enr::builder()
            .ip4("203.0.113.1".parse().unwrap())
            .udp4(9000)
            .build(&key)
            .unwrap();
        let mapped = enr_v6("::ffff:203.0.113.2");

        assert!(!ip_filter(&mapped, &mut [ipv4].iter(), 1));
    }
}
