//! Small read-only queries that ask devices to describe themselves.
//! They fill in what a port scan cannot tell: names, models, ink levels.

pub mod http;
pub mod ipp;
pub mod mdns;
pub mod netbios;
pub mod snmp;
pub mod ssdp;
pub mod tv;
