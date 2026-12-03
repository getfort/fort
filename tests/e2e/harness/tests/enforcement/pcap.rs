//! Captures plain HTTP to the relay (`tcpdump -i lo -U 'tcp dst port 7450'`; it arrives on `lo`,
//! L-D2, L-D10) and splits it into requests: pcap global and record headers, the link header
//! (Ethernet, Linux cooked v1 or v2), IPv4, TCP, per-flow reassembly by sequence number, then
//! HTTP/1.1 framing by `Content-Length`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::util::{Context as _, Res};

/// One HTTP request as it crossed the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawRequest {
    /// The first header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A running capture into `file`.
pub struct Capture {
    child: Child,
}

impl Capture {
    /// Starts tcpdump, unguarded (the test observes), and returns once it says it is listening.
    /// `--immediate-mode` hands every packet over as it arrives; without it a filtered capture of
    /// a quiet interface keeps its packets in the kernel's buffer until a timeout, and killing
    /// tcpdump after the call loses them.
    pub fn start(file: &Path) -> Res<Self> {
        let log = file.with_extension("log");
        let child = Command::new("tcpdump")
            .args(["-i", "lo", "--immediate-mode", "-U", "-s", "0", "-w"])
            .arg(file)
            .arg("tcp dst port 7450")
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).ctx("tcpdump log")?)
            .spawn()
            .ctx("tcpdump")?;
        let mut capture = Self { child };
        let listening = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            std::fs::read_to_string(&log).is_ok_and(|t| t.contains("listening on"))
        });
        let _ = std::fs::remove_file(&log);
        if !listening {
            capture.stop();
            return Err("tcpdump was not listening after 10 s".to_owned());
        }
        Ok(capture)
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Stops it (every packet is already written) and parses the file.
    pub fn finish(mut self, file: &Path) -> Res<Vec<RawRequest>> {
        std::thread::sleep(std::time::Duration::from_millis(500));
        self.stop();
        parse(&std::fs::read(file).ctx("capture file")?)
    }
}

fn u16_at(b: &[u8], at: usize, le: bool) -> Option<u16> {
    let s: [u8; 2] = b.get(at..at + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(s)
    } else {
        u16::from_be_bytes(s)
    })
}

fn u32_at(b: &[u8], at: usize, le: bool) -> Option<u32> {
    let s: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
}

/// Flow key: source address and port, destination address and port.
type Flow = ([u8; 4], u16, [u8; 4], u16);

/// One TCP payload of a flow at its sequence number.
fn segment(frame: &[u8], link: u32) -> Option<(Flow, u32, Vec<u8>)> {
    let (ip_at, ethertype) = match link {
        1 => (14, u16_at(frame, 12, false)?),
        113 => (16, u16_at(frame, 14, false)?),
        276 => (20, u16_at(frame, 0, false)?),
        _ => return None,
    };
    let ip = frame.get(ip_at..)?;
    if ethertype != 0x0800 || ip.first()? >> 4 != 4 || *ip.get(9)? != 6 {
        return None;
    }
    let ihl = usize::from(ip.first()? & 0x0f) * 4;
    let total = usize::from(u16_at(ip, 2, false)?);
    let tcp = ip.get(ihl..total.min(ip.len()))?;
    let off = usize::from(tcp.get(12)? >> 4) * 4;
    let src: [u8; 4] = ip.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = ip.get(16..20)?.try_into().ok()?;
    let flow = (src, u16_at(tcp, 0, false)?, dst, u16_at(tcp, 2, false)?);
    Some((flow, u32_at(tcp, 4, false)?, tcp.get(off..)?.to_vec()))
}

/// The requests in a pcap file, flow by flow.
pub fn parse(file: &[u8]) -> Res<Vec<RawRequest>> {
    let magic = u32_at(file, 0, true).ctx("pcap header")?;
    let le = match magic {
        0xa1b2_c3d4 | 0xa1b2_3c4d => true,
        0xd4c3_b2a1 | 0x4d3c_b2a1 => false,
        _ => return Err(format!("not a pcap file (magic {magic:#x})")),
    };
    let link = u32_at(file, 20, le).ctx("link type")?;
    let mut flows: BTreeMap<Flow, BTreeMap<u32, Vec<u8>>> = BTreeMap::new();
    let mut at = 24;
    while let Some(len) = u32_at(file, at + 8, le) {
        let len = usize::try_from(len).ctx("record length")?;
        let frame = file.get(at + 16..at + 16 + len).ctx("truncated record")?;
        if let Some((flow, seq, data)) = segment(frame, link).filter(|s| !s.2.is_empty()) {
            flows.entry(flow).or_default().entry(seq).or_insert(data);
        }
        at += 16 + len;
    }
    let mut out = Vec::new();
    for segments in flows.values() {
        let mut stream = Vec::new();
        let mut next: Option<u32> = None;
        for (seq, data) in segments {
            let skip = next.map_or(0, |n| usize::try_from(n.wrapping_sub(*seq)).unwrap_or(0));
            if next.is_some_and(|n| n.wrapping_sub(*seq) > u32::MAX / 2) {
                return Err("a gap in a captured flow".to_owned());
            }
            stream.extend(data.get(skip.min(data.len())..).unwrap_or_default());
            let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
            next = Some(next.map_or(seq.wrapping_add(len), |n| n.max(seq.wrapping_add(len))));
        }
        out.extend(split_http(&stream)?);
    }
    Ok(out)
}

/// HTTP/1.1 requests one after another in a byte stream.
pub fn split_http(mut stream: &[u8]) -> Res<Vec<RawRequest>> {
    let mut out = Vec::new();
    while !stream.is_empty() {
        let end = stream
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ctx("an unterminated request head")?;
        let head = String::from_utf8_lossy(stream.get(..end).unwrap_or_default()).into_owned();
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let (method, path) = (
            first.next().unwrap_or_default().to_owned(),
            first.next().unwrap_or_default().to_owned(),
        );
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            })
            .collect();
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(Ok(0), |(_, v)| v.parse())
            .ctx("content-length")?;
        let body = stream
            .get(end + 4..end + 4 + len)
            .ctx("a truncated body")?
            .to_vec();
        out.push(RawRequest {
            method,
            path,
            headers,
            body,
        });
        stream = stream.get(end + 4 + len..).unwrap_or_default();
    }
    Ok(out)
}
