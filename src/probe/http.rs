//! A minimal HTTP/1 client for plain-text requests inside the local network.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const MAX_BODY: usize = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(3);

pub fn get(ip: Ipv4Addr, port: u16, path: &str) -> Option<String> {
    let body = request(ip, port, "GET", path, "", &[])?;
    Some(String::from_utf8_lossy(&body).into_owned())
}

/// The text between `<title>` and `</title>`, on one line.
pub fn title(page: &str) -> Option<String> {
    // Only ASCII letters change, so positions stay the same in both versions.
    let lower = page.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let start = start + lower[start..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = page[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
    (!title.is_empty()).then(|| title.chars().take(80).collect())
}

/// Returns the body of a 200 response. Redirects are not followed.
pub fn request(
    ip: Ipv4Addr,
    port: u16,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), TIMEOUT).ok()?;
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: NetLantern\r\n\
         Accept: */*\r\nConnection: close\r\n"
    );
    if !body.is_empty() {
        head += &format!("Content-Type: {content_type}\r\nContent-Length: {}\r\n", body.len());
    }
    head += "\r\n";
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(body).ok()?;

    let deadline = Instant::now() + TIMEOUT * 2;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    // Some devices ignore "Connection: close", so stop once the body is complete.
    while raw.len() < MAX_BODY && Instant::now() < deadline && !is_complete(&raw) {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
        }
    }
    parse(&raw)
}

fn split_head(raw: &[u8]) -> Option<(String, &[u8])> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase(), &raw[end + 4..]))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == name)).map(|(_, v)| v.trim())
}

fn is_complete(raw: &[u8]) -> bool {
    let Some((head, body)) = split_head(raw) else { return false };
    if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return body.ends_with(b"0\r\n\r\n");
    }
    header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()).is_some_and(|len| body.len() >= len)
}

fn parse(raw: &[u8]) -> Option<Vec<u8>> {
    let (head, body) = split_head(raw)?;
    if head.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    if header(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        return Some(dechunk(body));
    }
    Some(body.to_vec())
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(end) = body.windows(2).position(|w| w == b"\r\n") {
        let line = String::from_utf8_lossy(&body[..end]);
        let size = line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size, 16) else { break };
        let start = end + 2;
        if size == 0 || start >= body.len() {
            break;
        }
        let stop = start.saturating_add(size).min(body.len());
        out.extend_from_slice(&body[start..stop]);
        body = body.get(stop + 2..).unwrap_or_default();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_chunked_bodies() {
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert!(is_complete(raw));
        assert_eq!(parse(raw).unwrap(), b"Wikipedia");
    }

    #[test]
    fn survives_broken_chunks() {
        assert_eq!(dechunk(b"FFFFFFFFFFFFFFFF\r\nabc"), b"abc");
        assert_eq!(dechunk(b"zz\r\nabc"), b"");
    }

    #[test]
    fn finds_titles() {
        assert_eq!(title("<TITLE lang=en>\n My \u{e9} Router </TITLE>").as_deref(), Some("My \u{e9} Router"));
        assert_eq!(title("<title></title>"), None);
        assert_eq!(title("<title>unfinished"), None);
    }

    #[test]
    fn only_accepts_200() {
        assert!(parse(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").is_none());
    }
}
