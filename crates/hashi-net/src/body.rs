//! Corps HTTP alimenté par un canal borné : streaming avec contre-pression et *trailers*.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use hyper::body::{Body, Frame};
use tokio::sync::mpsc;

/// Trailer HTTP/2 portant le condensat BLAKE3 (hexadécimal) des données envoyées.
pub const BLAKE3_TRAILER: &str = "hashi-blake3";
/// En-tête : taille annoncée du fichier (octets).
pub const SIZE_HEADER: &str = "hashi-size";
/// En-tête : date de modification (« secondes.nanosecondes »).
pub const MTIME_HEADER: &str = "hashi-mtime";
/// Taille des blocs lus sur le disque.
pub const CHUNK: usize = 256 * 1024;

pub type FrameResult = Result<Frame<Bytes>, io::Error>;

/// Corps de message dont les trames arrivent par un canal.
/// Une erreur envoyée dans le canal interrompt le flux (RST_STREAM) : le récepteur abandonne.
pub struct ChannelBody {
    rx: mpsc::Receiver<FrameResult>,
}

/// Canal borné à `capacity` trames : la mémoire utilisée reste constante quelle que soit la taille.
pub fn channel(capacity: usize) -> (mpsc::Sender<FrameResult>, ChannelBody) {
    let (tx, rx) = mpsc::channel(capacity);
    (tx, ChannelBody { rx })
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrameResult>> {
        self.rx.poll_recv(cx)
    }
}

/// Trame de trailers contenant le condensat.
pub fn hash_trailer(hash: &[u8; 32]) -> Frame<Bytes> {
    let mut map = HeaderMap::new();
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    map.insert(BLAKE3_TRAILER, HeaderValue::from_str(&hex).expect("hexadécimal ASCII"));
    Frame::trailers(map)
}

/// Lit le condensat dans des trailers.
pub fn parse_hash_trailer(map: &HeaderMap) -> Option<[u8; 32]> {
    let s = map.get(BLAKE3_TRAILER)?.to_str().ok()?;
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, c) in s.as_bytes().chunks(2).enumerate() {
        let hi = (c[0] as char).to_digit(16)?;
        let lo = (c[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// « secondes.nanosecondes ».
pub fn format_mtime(sec: i64, nsec: u32) -> String {
    format!("{sec}.{nsec:09}")
}

pub fn parse_mtime(s: &str) -> Option<(i64, u32)> {
    let (a, b) = s.split_once('.')?;
    let nsec: u32 = b.parse().ok().filter(|n| *n < 1_000_000_000)?;
    Some((a.parse().ok()?, nsec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailer_and_mtime_roundtrip() {
        let h = [0xabu8; 32];
        let f = hash_trailer(&h);
        assert_eq!(parse_hash_trailer(f.trailers_ref().unwrap()), Some(h));
        let mut bad = HeaderMap::new();
        bad.insert(BLAKE3_TRAILER, HeaderValue::from_static("zz"));
        assert_eq!(parse_hash_trailer(&bad), None);
        assert_eq!(parse_mtime(&format_mtime(1_600_000_000, 5)), Some((1_600_000_000, 5)));
        assert_eq!(parse_mtime("-3.000000001"), Some((-3, 1)));
        assert_eq!(parse_mtime("1.1000000000"), None);
        assert_eq!(parse_mtime("abc"), None);
    }
}
