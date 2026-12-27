//! UPnP discovery: devices answer a multicast question with a link to an XML
//! file that states their name, maker and model.

use super::http;
use crate::model::Upnp;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

pub fn discover(source: Ipv4Addr) -> HashMap<Ipv4Addr, Vec<Upnp>> {
    let links = search(source).unwrap_or_default();
    let mut found: HashMap<Ipv4Addr, Vec<Upnp>> = HashMap::new();
    std::thread::scope(|scope| {
        let jobs: Vec<_> = links
            .into_iter()
            .map(|(ip, port, path, server)| {
                scope.spawn(move || {
                    let xml = http::get(ip, port, &path)?;
                    Some((ip, parse_description(&xml, server)?))
                })
            })
            .collect();
        for (ip, info) in jobs.into_iter().filter_map(|j| j.join().ok().flatten()) {
            found.entry(ip).or_default().push(info);
        }
    });
    found
}

type Link = (Ipv4Addr, u16, String, String);

fn search(source: Ipv4Addr) -> std::io::Result<BTreeSet<Link>> {
    let socket = UdpSocket::bind((source, 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut links = BTreeSet::new();
    let mut buffer = [0u8; 4096];
    for target in ["ssdp:all", "upnp:rootdevice", "urn:dial-multiscreen-org:service:dial:1"] {
        let message = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
             MX: 2\r\nST: {target}\r\n\r\n"
        );
        socket.send_to(message.as_bytes(), ("239.255.255.250", 1900))?;
    }
    let deadline = Instant::now() + Duration::from_millis(3500);
    while Instant::now() < deadline && links.len() < 256 {
        let Ok((n, from)) = socket.recv_from(&mut buffer) else { continue };
        let IpAddr::V4(ip) = from.ip() else { continue };
        links.extend(parse_answer(ip, &String::from_utf8_lossy(&buffer[..n])));
    }
    Ok(links)
}

/// Only accepts links that point back to the device that answered, so nothing
/// on the network can make this app contact another host.
fn parse_answer(ip: Ipv4Addr, text: &str) -> Option<Link> {
    let header = |name: &str| {
        text.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
    };
    let location = header("location")?;
    let rest = location.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = host.split_once(':').unwrap_or((host, "80"));
    if host.parse() != Ok(ip) || path.contains(char::is_whitespace) {
        return None;
    }
    Some((ip, port.parse().ok()?, format!("/{path}"), header("server").unwrap_or_default()))
}

fn parse_description(xml: &str, server: String) -> Option<Upnp> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}').trim()).ok()?;
    let device = doc.descendants().find(|n| n.tag_name().name() == "device")?;
    let text = |name: &str| {
        device
            .children()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    Some(Upnp {
        server,
        device_type: text("deviceType"),
        friendly_name: text("friendlyName"),
        manufacturer: text("manufacturer"),
        model_name: text("modelName"),
        model_number: text("modelNumber"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);

    #[test]
    fn follows_only_links_to_the_answering_device() {
        let own = "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.5:9197/dmr\r\nServer: Test\r\n\r\n";
        assert_eq!(parse_answer(IP, own), Some((IP, 9197, "/dmr".into(), "Test".into())));
        let other = "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.99:80/x\r\n\r\n";
        assert_eq!(parse_answer(IP, other), None);
    }

    #[test]
    fn reads_the_description() {
        let xml = r#"<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
            <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
            <friendlyName>Living room</friendlyName><modelName>X1</modelName></device></root>"#;
        let info = parse_description(xml, String::new()).unwrap();
        assert_eq!(info.friendly_name, "Living room");
        assert_eq!(info.model_name, "X1");
        assert_eq!(info.manufacturer, "");
    }
}
