//! Explicit, bounded throughput measurements for the controller.

use super::{connect_probe, ParsedUrl};
use meowz_common::ProxyAdapter;
use meowz_transport::Stream;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::time::{timeout_at, Instant};

pub const MAX_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TIME: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
pub enum Direction {
    Download,
    Upload,
}

pub struct Measurement {
    pub bytes: usize,
    pub elapsed: Duration,
    pub setup: Duration,
    pub time_limited: bool,
}

pub async fn measure(
    proxy: &dyn ProxyAdapter,
    url: &str,
    direction: Direction,
    bytes: usize,
    time: Duration,
) -> Result<Measurement, String> {
    let url = ParsedUrl::parse(url)
        .filter(|url| !url.host.is_empty() && !url.host.contains('@') && url.port != 0)
        .ok_or("invalid speed test URL")?;
    if !(1..=MAX_BYTES).contains(&bytes) || time.is_zero() || time > MAX_TIME {
        return Err("speed test limits are out of range".into());
    }
    let started = Instant::now();
    let deadline = started + time;
    let mut stream = timeout_at(deadline, connect_probe(proxy, &url))
        .await
        .map_err(|_| "speed test setup timed out")??;
    let setup = started.elapsed();

    let host = url.host_header();
    let head = match direction {
        Direction::Download => format!(
            "GET {} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\
             Accept-Encoding: identity\r\n\r\n",
            url.path
        ),
        Direction::Upload => format!(
            "POST {} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\
             Accept-Encoding: identity\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {bytes}\r\n\r\n",
            url.path
        ),
    };
    timeout_at(deadline, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| "speed test request timed out")?
        .map_err(|e| e.to_string())?;
    let mut stream = BufReader::with_capacity(4096, stream);
    match direction {
        Direction::Download => {
            timeout_at(deadline, read_response(&mut stream, true))
                .await
                .map_err(|_| "speed test response timed out")??;
            let started = Instant::now();
            let mut count = 0;
            let mut buf = [0u8; 8192];
            let mut time_limited = false;
            while count < bytes {
                let limit = (bytes - count).min(buf.len());
                match timeout_at(deadline, stream.read(&mut buf[..limit])).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => count += n,
                    Ok(Err(err)) => return Err(err.to_string()),
                    Err(_) => {
                        time_limited = true;
                        break;
                    }
                }
            }
            if count == 0 {
                return Err("speed test response had no payload".into());
            }
            Ok(Measurement {
                bytes: count,
                elapsed: started.elapsed(),
                setup,
                time_limited,
            })
        }
        Direction::Upload => {
            let started = Instant::now();
            timeout_at(deadline, async {
                // Reuse one random chunk to avoid allocating the entire
                // request. It also prevents a compressed proxy transport
                // from turning a zero-filled upload into a trivial sample.
                let mut payload = [0u8; 8192];
                rand::fill(&mut payload[..]);
                let mut remaining = bytes;
                while remaining != 0 {
                    let count = remaining.min(payload.len());
                    stream
                        .get_mut()
                        .write_all(&payload[..count])
                        .await
                        .map_err(|e| e.to_string())?;
                    remaining -= count;
                }
                stream.get_mut().flush().await.map_err(|e| e.to_string())?;
                // The endpoint must consume the request body before sending
                // a 2xx. Local buffered writes alone are not delivery.
                read_response(&mut stream, false).await
            })
            .await
            .map_err(|_| "speed test upload timed out")??;
            Ok(Measurement {
                bytes,
                elapsed: started.elapsed(),
                setup,
                time_limited: false,
            })
        }
    }
}

async fn read_response(
    stream: &mut BufReader<Box<dyn Stream>>,
    download: bool,
) -> Result<(), String> {
    let mut head = stream.take(16 * 1024);
    let mut line = String::new();
    head.read_line(&mut line).await.map_err(|e| e.to_string())?;
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().unwrap_or_default();
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    if !version.starts_with("HTTP/1.") || !(200..300).contains(&status) {
        return Err(format!("speed test unexpected HTTP status {status}"));
    }
    loop {
        line.clear();
        if head.read_line(&mut line).await.map_err(|e| e.to_string())? == 0 {
            return Err("speed test response head incomplete or too large".into());
        }
        if line == "\r\n" || line == "\n" {
            return Ok(());
        }
        if let Some((key, value)) = line.split_once(':') {
            if download
                && (key.eq_ignore_ascii_case("transfer-encoding")
                    || key.eq_ignore_ascii_case("content-encoding"))
                && !value.trim().eq_ignore_ascii_case("identity")
            {
                return Err("speed test download requires an unencoded response body".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DirectAdapter;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn adaptive_upload_counts_only_acknowledged_payload_at_the_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/upload", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut socket = BufReader::new(listener.accept().await.unwrap().0);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            assert!(head.starts_with("POST /upload HTTP/1.0\r\n"));
            assert!(head.contains("Content-Length: 12288\r\n"));
            let mut data = [0; 12288];
            socket.read_exact(&mut data).await.unwrap();
            socket
                .get_mut()
                .write_all(b"HTTP/1.0 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });
        let result = measure(
            &DirectAdapter::new(),
            &endpoint,
            Direction::Upload,
            12288,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(result.bytes, 12288);
        assert!(!result.time_limited);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn adaptive_light_probe_sends_head_and_bounds_the_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/head", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for overlong in [false, true] {
                let mut socket = BufReader::new(listener.accept().await.unwrap().0);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line, "HEAD /head HTTP/1.1\r\n");
                if overlong {
                    socket.get_mut().write_all(&[b'X'; 4096]).await.unwrap();
                } else {
                    socket
                        .get_mut()
                        .write_all(b"HTTP/1.0 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                }
            }
        });
        let direct = DirectAdapter::new();
        for success in [true, false] {
            let result = crate::health::light_url_test(
                &direct,
                &endpoint,
                Some("204"),
                Duration::from_secs(3),
            )
            .await;
            assert_eq!(result.is_ok(), success);
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn adaptive_download_omits_body_headers_and_host_header_omits_default_ports() {
        assert_eq!(
            ParsedUrl::parse("https://speed.example.net/bin")
                .unwrap()
                .host_header(),
            "speed.example.net"
        );
        assert_eq!(
            ParsedUrl::parse("http://speed.example.net:80/bin")
                .unwrap()
                .host_header(),
            "speed.example.net"
        );
        assert_eq!(
            ParsedUrl::parse("https://speed.example.net:8443/bin")
                .unwrap()
                .host_header(),
            "speed.example.net:8443"
        );
        assert_eq!(
            ParsedUrl::parse("https://[::1]/bin").unwrap().host_header(),
            "[::1]"
        );
        assert_eq!(
            ParsedUrl::parse("http://[::1]:8080/bin")
                .unwrap()
                .host_header(),
            "[::1]:8080"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = format!("http://{addr}/down");
        let server = tokio::spawn(async move {
            let mut socket = BufReader::new(listener.accept().await.unwrap().0);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            assert!(head.starts_with("GET /down HTTP/1.0\r\n"));
            assert!(head.contains(&format!("Host: {addr}\r\n")));
            assert!(!head.to_ascii_lowercase().contains("content-length:"));
            assert!(!head.to_ascii_lowercase().contains("content-type:"));
            socket
                .get_mut()
                .write_all(b"HTTP/1.0 200 OK\r\n\r\n0123456789abcdef")
                .await
                .unwrap();
        });
        let result = measure(
            &DirectAdapter::new(),
            &endpoint,
            Direction::Download,
            8,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(result.bytes, 8);
        server.await.unwrap();
    }
}
