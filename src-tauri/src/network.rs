use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::process::Command;
use tokio::time::timeout;
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};

const DEFAULT_TIMEOUT_MS: u64 = 8_000;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_HEADERS: usize = 64;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseHeader {
    name: String,
    value: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseCheck {
    request_method: String,
    status_line: String,
    status_code: u16,
    headers: Vec<HttpResponseHeader>,
    resolved_addresses: Vec<String>,
    connected_address: String,
    sni: Option<String>,
    tls_version: Option<String>,
    tls_cipher: Option<String>,
    cdn_provider: Option<String>,
    elapsed_ms: u128,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemTrafficCounters {
    received_bytes: u64,
    sent_bytes: u64,
}

fn parse_system_traffic(content: &str) -> Result<SystemTrafficCounters, String> {
    let mut received_bytes = 0_u64;
    let mut sent_bytes = 0_u64;
    let mut interface_count = 0_usize;

    for line in content.lines().skip(2) {
        let Some((name, counters)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }

        let counters = counters.split_whitespace().collect::<Vec<_>>();
        if counters.len() < 16 {
            return Err(format!("Incomplete network counters for interface {name}."));
        }
        let received = counters[0]
            .parse::<u64>()
            .map_err(|error| format!("Invalid receive counter for interface {name}: {error}"))?;
        let sent = counters[8]
            .parse::<u64>()
            .map_err(|error| format!("Invalid transmit counter for interface {name}: {error}"))?;

        received_bytes = received_bytes.saturating_add(received);
        sent_bytes = sent_bytes.saturating_add(sent);
        interface_count += 1;
    }

    if interface_count == 0 {
        return Err("No non-loopback network interfaces were found.".into());
    }

    Ok(SystemTrafficCounters {
        received_bytes,
        sent_bytes,
    })
}

#[tauri::command]
pub fn system_traffic_counters() -> Result<SystemTrafficCounters, String> {
    let content = fs::read_to_string("/proc/net/dev")
        .map_err(|error| format!("Could not read Linux network counters: {error}"))?;
    parse_system_traffic(&content)
}

fn validate_host(host: &str) -> Result<(), String> {
    let host = host.trim();
    if host.is_empty()
        || host.starts_with('-')
        || host.len() > 253
        || host
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err("Enter a valid hostname or IP address.".into());
    }
    Ok(())
}

fn validate_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("Port must be between 1 and 65535.".into());
    }
    Ok(())
}

fn bounded_timeout(timeout_ms: Option<u64>) -> Duration {
    Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).clamp(100, MAX_TIMEOUT_MS))
}

fn network_error(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => "Connection refused".into(),
        io::ErrorKind::TimedOut => "Connection timed out".into(),
        io::ErrorKind::NotFound => "DNS resolution failed".into(),
        _ => format!("Network operation failed: {error}"),
    }
}

async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    validate_host(host)?;
    validate_port(port)?;
    let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        lookup_host((host, port))
            .await
            .map_err(|error| format!("DNS resolution failed: {}", network_error(&error)))?
            .collect::<Vec<_>>()
    };
    if addresses.is_empty() {
        return Err("DNS resolution failed: the hostname returned no addresses.".into());
    }
    Ok(addresses)
}

async fn connect_to(host: &str, port: u16, limit: Duration) -> Result<TcpStream, String> {
    let addresses = timeout(limit, resolve(host, port))
        .await
        .map_err(|_| "DNS resolution timed out".to_string())??;

    connect_resolved(&addresses, limit).await.map(|(stream, _)| stream)
}

async fn connect_resolved(
    addresses: &[SocketAddr],
    limit: Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last_error = None;
    for address in addresses {
        match timeout(limit, TcpStream::connect(*address)).await {
            Ok(Ok(stream)) => return Ok((stream, *address)),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => return Err("Connection timed out".into()),
        }
    }
    Err(last_error
        .as_ref()
        .map(network_error)
        .unwrap_or_else(|| "Could not connect to the resolved address.".into()))
}

#[tauri::command]
pub async fn test_dns(host: String, timeout_ms: Option<u64>) -> Result<Vec<String>, String> {
    validate_host(&host)?;
    let limit = bounded_timeout(timeout_ms);
    let addresses = timeout(limit, async {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok::<Vec<IpAddr>, String>(vec![ip]);
        }
        let results = lookup_host((host.as_str(), 0))
            .await
            .map_err(|error| format!("DNS resolution failed: {}", network_error(&error)))?;
        let mut ips = results.map(|address| address.ip()).collect::<Vec<_>>();
        ips.sort();
        ips.dedup();
        if ips.is_empty() {
            return Err("DNS resolution failed: the hostname returned no addresses.".into());
        }
        Ok(ips)
    })
    .await
    .map_err(|_| "DNS resolution timed out".to_string())??;
    Ok(addresses.into_iter().map(|address| address.to_string()).collect())
}

fn validate_dns_name(host: &str) -> Result<Vec<&str>, String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return Err("Enter a valid DNS name.".into());
    }
    let labels = host.split('.').collect::<Vec<_>>();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err("DNS name must contain valid ASCII labels (use IDNA/punycode for international names).".into());
    }
    Ok(labels)
}

fn build_dns_query(host: &str, id: u16) -> Result<Vec<u8>, String> {
    let labels = validate_dns_name(host)?;
    let mut query = Vec::with_capacity(host.len() + 18);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in labels {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    Ok(query)
}

fn skip_dns_name(packet: &[u8], start: usize) -> Result<usize, String> {
    let mut position = start;
    let mut return_position = None;
    let mut jumps = 0;
    loop {
        let length = *packet.get(position).ok_or("Malformed DNS response name.")?;
        if length & 0xc0 == 0xc0 {
            let second = *packet.get(position + 1).ok_or("Malformed DNS compression pointer.")?;
            let target = (usize::from(length & 0x3f) << 8) | usize::from(second);
            if target >= packet.len() || jumps >= 16 {
                return Err("Invalid DNS compression pointer.".into());
            }
            return_position.get_or_insert(position + 2);
            position = target;
            jumps += 1;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err("Invalid DNS label encoding.".into());
        }
        position += 1;
        if length == 0 {
            return Ok(return_position.unwrap_or(position));
        }
        position = position
            .checked_add(usize::from(length))
            .filter(|end| *end <= packet.len())
            .ok_or("Malformed DNS label.")?;
    }
}

fn parse_dns_response(packet: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>, String> {
    if packet.len() < 12 {
        return Err("DNS response header is incomplete.".into());
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err("DNS response ID did not match the query.".into());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err("Received a DNS packet that is not a response.".into());
    }
    if flags & 0x0200 != 0 {
        return Err("UDP DNS response was truncated; this check does not retry over TCP.".into());
    }
    let response_code = flags & 0x000f;
    if response_code != 0 {
        let reason = match response_code {
            1 => "format error",
            2 => "resolver failure",
            3 => "name does not exist",
            4 => "query type not supported",
            5 => "query refused",
            _ => "unknown response code",
        };
        return Err(format!("UDP DNS resolver returned {reason} (rcode {response_code})."));
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count != 1 {
        return Err("DNS response did not contain the expected question.".into());
    }
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
    let question_end = skip_dns_name(packet, 12)?
        .checked_add(4)
        .filter(|end| *end <= packet.len())
        .ok_or("DNS response question is incomplete.")?;
    let mut position = question_end;
    let mut addresses = Vec::new();
    for _ in 0..answer_count {
        position = skip_dns_name(packet, position)?;
        let fixed_end = position.checked_add(10).filter(|end| *end <= packet.len())
            .ok_or("DNS answer record is incomplete.")?;
        let record_type = u16::from_be_bytes([packet[position], packet[position + 1]]);
        let record_class = u16::from_be_bytes([packet[position + 2], packet[position + 3]]);
        let data_length = usize::from(u16::from_be_bytes([packet[position + 8], packet[position + 9]]));
        let data_start = fixed_end;
        let data_end = data_start.checked_add(data_length).filter(|end| *end <= packet.len())
            .ok_or("DNS answer data is incomplete.")?;
        if record_type == 1 && record_class == 1 && data_length == 4 {
            addresses.push(Ipv4Addr::new(
                packet[data_start],
                packet[data_start + 1],
                packet[data_start + 2],
                packet[data_start + 3],
            ));
        }
        position = data_end;
    }
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        return Err("UDP DNS response contained no IPv4 A records.".into());
    }
    Ok(addresses)
}

#[tauri::command]
pub async fn test_udp_dns(
    host: String,
    resolver_host: String,
    resolver_port: u16,
    timeout_ms: Option<u64>,
) -> Result<String, String> {
    let host = host.trim().trim_end_matches('.').to_string();
    validate_dns_name(&host)?;
    let resolver: IpAddr = resolver_host
        .trim()
        .parse()
        .map_err(|_| "DNS resolver must be an IPv4 or IPv6 address.".to_string())?;
    validate_port(resolver_port)?;
    let uuid = uuid::Uuid::new_v4();
    let id = u16::from_be_bytes([uuid.as_bytes()[0], uuid.as_bytes()[1]]);
    let query = build_dns_query(&host, id)?;
    let limit = bounded_timeout(timeout_ms);
    timeout(limit, async {
        let bind_address = match resolver {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        };
        let socket = UdpSocket::bind(bind_address)
            .await
            .map_err(|error| format!("Could not open UDP socket: {}", network_error(&error)))?;
        socket
            .connect(SocketAddr::new(resolver, resolver_port))
            .await
            .map_err(|error| format!("Could not reach DNS resolver: {}", network_error(&error)))?;
        socket
            .send(&query)
            .await
            .map_err(|error| format!("Could not send UDP DNS query: {}", network_error(&error)))?;
        let mut response = [0_u8; 4096];
        let received = socket
            .recv(&mut response)
            .await
            .map_err(|error| format!("Could not receive UDP DNS response: {}", network_error(&error)))?;
        let addresses = parse_dns_response(&response[..received], id)?;
        Ok(format!(
            "UDP DNS A query for {host} via {resolver}:{resolver_port} returned {}.",
            addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        ))
    })
    .await
    .map_err(|_| format!("UDP DNS query to {resolver}:{resolver_port} timed out."))?
}

#[tauri::command]
pub async fn test_tls(
    host: String,
    port: u16,
    timeout_ms: Option<u64>,
) -> Result<String, String> {
    validate_host(&host)?;
    validate_port(port)?;
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| "TLS certificate validation requires a DNS hostname.".to_string())?;
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let limit = bounded_timeout(timeout_ms);
    timeout(limit, async {
        let stream = connect_to(&host, port, limit).await?;
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|error| format!("TLS handshake or certificate validation failed: {error}"))?;
        let connection = tls_stream.get_ref().1;
        let version = connection
            .protocol_version()
            .map(|value| format!("{value:?}"))
            .unwrap_or_else(|| "unknown".into());
        let cipher = connection
            .negotiated_cipher_suite()
            .map(|value| format!("{:?}", value.suite()))
            .unwrap_or_else(|| "unknown".into());
        let certificate_count = connection.peer_certificates().map_or(0, |chain| chain.len());
        Ok(format!(
            "TLS handshake succeeded for {host}:{port}; certificate chain: {certificate_count}; protocol: {version}; cipher: {cipher}."
        ))
    })
    .await
    .map_err(|_| format!("TLS handshake to {host}:{port} timed out."))?
}

#[tauri::command]
pub async fn check_http_response(
    host: String,
    port: u16,
    use_tls: bool,
    method: String,
    path: String,
    timeout_ms: Option<u64>,
) -> Result<HttpResponseCheck, String> {
    let host = host.trim().trim_end_matches('.').to_string();
    validate_host(&host)?;
    validate_port(port)?;
    validate_http_path(&path)?;
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        return Err("Only GET, HEAD, and OPTIONS probes are enabled; other methods may modify server data.".into());
    }
    if use_tls && host.parse::<IpAddr>().is_ok() {
        return Err("HTTPS response checks require a DNS hostname so SNI and certificate validation can be used.".into());
    }

    let limit = bounded_timeout(timeout_ms);
    let started_at = Instant::now();
    let result = timeout(limit, async {
        let addresses = resolve(&host, port).await?;
        let (stream, connected_address) = connect_resolved(&addresses, limit).await?;
        let resolved_addresses = addresses
            .iter()
            .map(|address| address.ip().to_string())
            .fold(Vec::new(), |mut found, address| {
                if found.len() < 8 && !found.contains(&address) {
                    found.push(address);
                }
                found
            });

        if use_tls {
            let server_name = ServerName::try_from(host.clone())
                .map_err(|_| "Could not use the hostname as TLS SNI.".to_string())?;
            let mut root_store = RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(config));
            let mut tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|error| format!("TLS handshake or certificate validation failed: {error}"))?;
            let connection = tls_stream.get_ref().1;
            let tls_version = connection.protocol_version().map(|value| format!("{value:?}"));
            let tls_cipher = connection
                .negotiated_cipher_suite()
                .map(|value| format!("{:?}", value.suite()));
            let response = exchange_http_headers(&mut tls_stream, &host, port, use_tls, &method, &path).await?;
            Ok::<_, String>((
                response,
                resolved_addresses,
                connected_address,
                Some(host.clone()),
                tls_version,
                tls_cipher,
            ))
        } else {
            let mut stream = stream;
            let response = exchange_http_headers(&mut stream, &host, port, use_tls, &method, &path).await?;
            Ok::<_, String>((
                response,
                resolved_addresses,
                connected_address,
                None,
                None,
                None,
            ))
        }
    })
    .await
    .map_err(|_| format!("HTTP response check to {host}:{port} timed out."))??;

    let (response, resolved_addresses, connected_address, sni, tls_version, tls_cipher) = result;
    let (status_line, status_code, headers) = parse_http_response_headers(&response)?;
    let cdn_provider = identify_cdn_provider(&headers);
    Ok(HttpResponseCheck {
        request_method: method,
        status_line,
        status_code,
        headers,
        resolved_addresses,
        connected_address: connected_address.to_string(),
        sni,
        tls_version,
        tls_cipher,
        cdn_provider,
        elapsed_ms: started_at.elapsed().as_millis(),
    })
}

fn validate_http_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 2_048
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|byte| byte <= b' ' || byte == 0x7f || byte >= 0x80)
    {
        return Err("Enter a path beginning with / using visible ASCII characters (maximum 2048 bytes).".into());
    }
    Ok(())
}

async fn exchange_http_headers<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    use_tls: bool,
    method: &str,
    path: &str,
) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority_host = if host.contains(':') && host.parse::<IpAddr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default_port = if use_tls { 443 } else { 80 };
    let authority = if port == default_port {
        authority_host
    } else {
        format!("{authority_host}:{port}")
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: RustTunnel/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("Could not send HTTP request: {}", network_error(&error)))?;

    let mut response = Vec::with_capacity(1_024);
    let mut buffer = [0_u8; 1_024];
    loop {
        if response.len() >= MAX_RESPONSE_BYTES {
            return Err("HTTP response headers exceeded the 16 KiB limit.".into());
        }
        let read = stream
            .read(&mut buffer)
            .await
            .map_err(|error| format!("Could not read HTTP response: {}", network_error(&error)))?;
        if read == 0 {
            return Err("Server disconnected before returning an HTTP response.".into());
        }
        response.extend_from_slice(&buffer[..read]);
        if let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            if header_end + 4 > MAX_RESPONSE_BYTES {
                return Err("HTTP response headers exceeded the 16 KiB limit.".into());
            }
            return Ok(response);
        }
    }
}

fn parse_http_response_headers(
    response: &[u8],
) -> Result<(String, u16, Vec<HttpResponseHeader>), String> {
    let response = String::from_utf8_lossy(response);
    let (header_block, _) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Server response did not contain a complete HTTP header block.".to_string())?;
    let mut lines = header_block.split("\r\n");
    let status_line = lines
        .next()
        .filter(|line| line.starts_with("HTTP/"))
        .ok_or_else(|| "Server returned an invalid HTTP status line.".to_string())?
        .to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Server returned an invalid HTTP status code.".to_string())?;
    let mut headers = Vec::new();
    for line in lines.take(MAX_RESPONSE_HEADERS) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty()
            || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            continue;
        }
        let value = if name.eq_ignore_ascii_case("set-cookie") {
            "[redacted]".to_string()
        } else {
            value.trim().chars().take(512).collect()
        };
        headers.push(HttpResponseHeader {
            name: name.to_string(),
            value,
        });
    }
    Ok((status_line, status_code, headers))
}

fn identify_cdn_provider(headers: &[HttpResponseHeader]) -> Option<String> {
    let normalized = headers
        .iter()
        .map(|header| format!("{}:{}", header.name.to_ascii_lowercase(), header.value.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join("\n");
    if normalized.contains("cf-ray") || normalized.contains("server:cloudflare") {
        Some("Cloudflare".into())
    } else if normalized.contains("x-amz-cf-id") || normalized.contains("cloudfront") {
        Some("Amazon CloudFront".into())
    } else if normalized.contains("akamai") || normalized.contains("x-akamai") {
        Some("Akamai".into())
    } else if normalized.contains("fastly") || normalized.contains("x-served-by:cache-") {
        Some("Fastly".into())
    } else if normalized.contains("x-vercel-id") {
        Some("Vercel".into())
    } else if normalized.contains("x-azure-ref") {
        Some("Azure Front Door".into())
    } else if normalized.contains("x-goog") || normalized.contains("google frontend") {
        Some("Google Cloud".into())
    } else if normalized.contains("x-cache:") || normalized.contains("via:") {
        Some("CDN or proxy indicators found".into())
    } else {
        None
    }
}

#[tauri::command]
pub async fn test_tcp(
    host: String,
    port: u16,
    timeout_ms: Option<u64>,
) -> Result<String, String> {
    validate_host(&host)?;
    validate_port(port)?;
    let stream = connect_to(&host, port, bounded_timeout(timeout_ms)).await?;
    drop(stream);
    Ok(format!("TCP connection to {host}:{port} succeeded."))
}

#[tauri::command]
pub async fn ping_host(host: String, timeout_ms: Option<u64>) -> Result<String, String> {
    validate_host(&host)?;
    let limit = bounded_timeout(timeout_ms);
    let wait_seconds = limit.as_secs().max(1).to_string();
    let result = timeout(
        limit,
        Command::new("ping")
            .arg("-n")
            .arg("-c")
            .arg("1")
            .arg("-W")
            .arg(&wait_seconds)
            .arg(&host)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("ICMP ping to {host} timed out"))?
    .map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            "ICMP ping is unavailable. Install the system ping utility (iputils-ping).".into()
        } else {
            format!("Could not run ICMP ping: {error}")
        }
    })?;

    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    if result.status.success() {
        let timing = output
            .split_whitespace()
            .find(|token| token.starts_with("time=") || token.starts_with("time<"))
            .map(|token| token.strip_prefix("time=").unwrap_or(token))
            .unwrap_or("reply received");
        return Ok(format!("ICMP reply from {host}: {timing}"));
    }

    if output.contains("Name or service not known")
        || output.contains("Temporary failure in name resolution")
    {
        return Err(format!("DNS resolution failed for {host}."));
    }
    Err(format!("No ICMP reply from {host}."))
}

#[tauri::command]
pub async fn test_http_connect(
    proxy_host: String,
    proxy_port: u16,
    target_host: String,
    target_port: u16,
    username: Option<String>,
    password: Option<String>,
    custom_headers: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<String, String> {
    let (_, _, result) = open_http_connect(
        &proxy_host,
        proxy_port,
        &target_host,
        target_port,
        username.as_deref(),
        password.as_deref(),
        custom_headers.as_deref(),
        timeout_ms,
    )
    .await?;
    Ok(result)
}

async fn open_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    custom_headers: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<(TcpStream, Vec<u8>, String), String> {
    validate_host(proxy_host)?;
    validate_host(target_host)?;
    validate_port(proxy_port)?;
    validate_port(target_port)?;

    if username.is_some() != password.is_some() {
        return Err("Provide both a proxy username and password, or leave both blank.".into());
    }
    if let (Some(username), Some(password)) = (username, password) {
        if username.contains(':') || username.chars().any(char::is_control) {
            return Err("Proxy username cannot contain a colon or control characters.".into());
        }
        if password.chars().any(char::is_control) {
            return Err("Proxy password cannot contain control characters.".into());
        }
    }
    let custom_headers = validate_custom_headers(custom_headers.unwrap_or_default())?;
    let limit = bounded_timeout(timeout_ms);
    timeout(limit, async {
        let mut stream = connect_to(proxy_host, proxy_port, limit).await?;
        let target = match target_host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => format!("[{target_host}]:{target_port}"),
            _ => format!("{target_host}:{target_port}"),
        };
        let mut request = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let (Some(username), Some(password)) = (username, password) {
            let token = STANDARD.encode(format!("{username}:{password}"));
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str(&custom_headers);
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|error| {
                format!(
                    "Could not send HTTP CONNECT request: {}",
                    network_error(&error)
                )
            })?;

        let mut response = Vec::with_capacity(1024);
        let mut buffer = [0_u8; 1024];
        let mut consumed = 0;
        let (header_end, status_line, status_code) = loop {
            if let Some(end) = response[consumed..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let header_end = consumed + end + 4;
                let (status_line, status_code, _) =
                    parse_http_response_headers(&response[consumed..header_end])?;
                if !matches!(
                    status_line.split_ascii_whitespace().next(),
                    Some("HTTP/1.0" | "HTTP/1.1")
                ) {
                    return Err("Proxy returned an unsupported HTTP version.".into());
                }
                if (100..200).contains(&status_code) && status_code != 101 {
                    consumed = header_end;
                    continue;
                }
                break (header_end, status_line, status_code);
            }
            let remaining = MAX_RESPONSE_BYTES - response.len();
            if remaining == 0 {
                return Err("Proxy response exceeded the 16 KiB header limit.".into());
            }
            let read_limit = remaining.min(buffer.len());
            let read = stream
                .read(&mut buffer[..read_limit])
                .await
                .map_err(|error| {
                    format!("Could not read proxy response: {}", network_error(&error))
                })?;
            if read == 0 {
                return Err("Proxy disconnected before returning a final HTTP response.".into());
            }
            response.extend_from_slice(&buffer[..read]);
        };

        if status_code == 407 {
            return Err("Proxy authentication failed (HTTP 407).".into());
        }
        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP CONNECT rejected: {status_line}"));
        }
        let result = format!("HTTP CONNECT to {target} succeeded ({status_line}).");
        Ok((stream, response.split_off(header_end), result))
    })
    .await
    .map_err(|_| "HTTP CONNECT timed out".to_string())?
}

#[derive(Default)]
pub struct ConnectForward(Mutex<Option<ForwardListener>>);

struct ForwardListener {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Drop for ForwardListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tauri::command]
pub async fn start_connect_forward(
    state: tauri::State<'_, ConnectForward>,
    proxy_host: String,
    proxy_port: u16,
    target_host: String,
    target_port: u16,
    username: Option<String>,
    password: Option<String>,
    custom_headers: Option<String>,
    share_address: Option<Ipv4Addr>,
    timeout_ms: Option<u64>,
) -> Result<String, String> {
    let mut running = state.0.lock().await;
    if running
        .as_ref()
        .is_some_and(|forward| !forward.task.is_finished())
    {
        return Err("Stop the active forward before starting another.".into());
    }

    if share_address.is_some_and(|address| !address.is_private() && !address.is_link_local()) {
        return Err("Use a private or link-local IPv4 address assigned to this computer.".into());
    }

    let (probe, _, _) = open_http_connect(
        &proxy_host,
        proxy_port,
        &target_host,
        target_port,
        username.as_deref(),
        password.as_deref(),
        custom_headers.as_deref(),
        timeout_ms,
    )
    .await?;
    drop(probe);

    let listener = TcpListener::bind((share_address.unwrap_or(Ipv4Addr::LOCALHOST), 0))
        .await
        .map_err(|error| format!("Could not open a local port: {error}"))?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let forward = spawn_connect_forward(
        listener,
        address,
        proxy_host,
        proxy_port,
        target_host,
        target_port,
        username,
        password,
        custom_headers,
        timeout_ms,
    );
    *running = Some(forward);
    Ok(address.to_string())
}

fn spawn_connect_forward(
    listener: TcpListener,
    address: SocketAddr,
    proxy_host: String,
    proxy_port: u16,
    target_host: String,
    target_port: u16,
    username: Option<String>,
    password: Option<String>,
    custom_headers: Option<String>,
    timeout_ms: Option<u64>,
) -> ForwardListener {
    let target = Arc::new((proxy_host, target_host, username, password, custom_headers));
    let (stop, mut shutdown) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = listener.accept(), if clients.len() < 32 => {
                    let (mut client, _) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => {
                            tracing::warn!(%error, "Local forward could not accept a connection");
                            break;
                        }
                    };
                    let target = Arc::clone(&target);
                    clients.spawn(async move {
                        let (proxy_host, target_host, username, password, headers) = &*target;
                        let result = async {
                            let (mut upstream, pending, _) = open_http_connect(
                                proxy_host, proxy_port, target_host, target_port,
                                username.as_deref(), password.as_deref(), headers.as_deref(), timeout_ms,
                            ).await?;
                            client.write_all(&pending).await.map_err(|error| error.to_string())?;
                            tokio::io::copy_bidirectional(&mut client, &mut upstream).await
                                .map_err(|error| error.to_string())?;
                            Ok::<_, String>(())
                        }.await;
                        if let Err(error) = result {
                            tracing::warn!(%error, "Forwarded connection ended with an error");
                        }
                    });
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
        clients.shutdown().await;
    });
    ForwardListener {
        address,
        stop: Some(stop),
        task,
    }
}

#[tauri::command]
pub async fn stop_connect_forward(state: tauri::State<'_, ConnectForward>) -> Result<(), String> {
    let mut running = state.0.lock().await;
    if let Some(mut forward) = running.take() {
        if let Some(stop) = forward.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut forward.task).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn connect_forward_status(
    state: tauri::State<'_, ConnectForward>,
) -> Result<Option<String>, String> {
    Ok(state
        .0
        .lock()
        .await
        .as_ref()
        .filter(|forward| !forward.task.is_finished())
        .map(|forward| forward.address.to_string()))
}

fn validate_custom_headers(headers: &str) -> Result<String, String> {
    if headers.len() > 8 * 1024 {
        return Err("Custom headers cannot exceed 8 KiB.".into());
    }
    let reserved = [
        "host",
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "content-length",
        "transfer-encoding",
        "upgrade",
        "expect",
    ];
    let mut output = String::new();
    for (index, line) in headers.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if index >= 32 {
            return Err("Custom headers are limited to 32 lines.".into());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("Custom header on line {} must use Name: value format.", index + 1))?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
        {
            return Err(format!("Invalid custom header name on line {}.", index + 1));
        }
        if reserved.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(format!("The {name} header is managed by RustTunnel."));
        }
        if value.chars().any(char::is_control) {
            return Err(format!("Invalid control character in header on line {}.", index + 1));
        }
        output.push_str(name);
        output.push_str(": ");
        output.push_str(value);
        output.push_str("\r\n");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, UdpSocket};

    #[tokio::test]
    async fn forward_skips_interim_response_and_relays_client_traffic() {
        timeout(Duration::from_secs(5), async {
            let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let proxy_port = proxy.local_addr().unwrap().port();
            let mock = tokio::spawn(async move {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"CONNECT example.test:443 HTTP/1.1\r\n"));
                assert!(String::from_utf8(request).unwrap().contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                stream
                    .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\nready")
                    .await
                    .unwrap();
                let mut data = [0; 4];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"ping");
                stream.write_all(b"pong").await.unwrap();
                assert_eq!(stream.read(&mut data).await.unwrap(), 0);
            });

            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut forward = spawn_connect_forward(
                listener,
                address,
                "127.0.0.1".into(),
                proxy_port,
                "example.test".into(),
                443,
                Some("user".into()),
                Some("pass".into()),
                None,
                Some(1000),
            );
            let mut client = TcpStream::connect(address).await.unwrap();
            let mut greeting = [0; 5];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"ready");
            client.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");

            forward.stop.take().unwrap().send(()).unwrap();
            (&mut forward.task).await.unwrap();
            assert_eq!(client.read(&mut response).await.unwrap(), 0);
            assert!(TcpStream::connect(address).await.is_err());
            mock.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn system_traffic_parser_sums_interfaces_and_ignores_loopback() {
        let content = "Inter-| Receive | Transmit\n\
                       face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n\
                       lo: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n\
                       eth0: 123 1 0 0 0 0 0 0 456 2 0 0 0 0 0 0\n\
                       wlan0: 50 1 0 0 0 0 0 0 70 2 0 0 0 0 0 0\n";
        let counters = parse_system_traffic(content).unwrap();
        assert_eq!(counters.received_bytes, 173);
        assert_eq!(counters.sent_bytes, 526);
    }

    #[test]
    fn dns_query_encodes_a_question_and_rejects_invalid_labels() {
        let query = build_dns_query("example.test", 0x1234).unwrap();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
        assert!(build_dns_query("bad..example", 0x1234).is_err());
    }

    #[tokio::test]
    async fn udp_dns_check_sends_query_and_reads_a_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut query = [0_u8; 512];
            let (size, peer) = server.recv_from(&mut query).await.unwrap();
            let query = &query[..size];
            assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
            assert_eq!(&query[query.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
            let question_end = skip_dns_name(query, 12).unwrap() + 4;
            let mut response = query[..question_end].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127,
                0, 0, 1,
            ]);
            server.send_to(&response, peer).await.unwrap();
        });

        let result = test_udp_dns(
            "example.test".into(),
            "127.0.0.1".into(),
            address.port(),
            Some(2_000),
        )
        .await
        .unwrap();

        assert!(result.contains("127.0.0.1"));
        responder.await.unwrap();
    }

    #[test]
    fn custom_headers_normalize_lines_and_reject_managed_headers() {
        assert!(validate_custom_headers("X-Test: safe\r\nX-Other: value").is_ok());
        assert!(validate_custom_headers("X-Test: value\r\nHost: attacker.invalid").is_err());
        assert!(validate_custom_headers("Authorization: Bearer token").is_err());
        assert!(validate_custom_headers("X-Test: value\r\nProxy-Authorization: Basic abc").is_err());
        assert!(validate_custom_headers("X-Test: safe\rInjected: yes").is_err());
    }

    #[test]
    fn response_checker_only_allows_read_only_methods_and_valid_paths() {
        assert!(validate_http_path("/health?check=1").is_ok());
        assert!(validate_http_path("https://example.test/").is_err());
        assert!(validate_http_path("/bad\r\nHost: injected").is_err());
    }

    #[tokio::test]
    async fn response_checker_reads_headers_and_redacts_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            assert!(String::from_utf8(request).unwrap().starts_with("OPTIONS /health HTTP/1.1\r\n"));
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nAllow: GET, HEAD, OPTIONS\r\nServer: cloudflare\r\nSet-Cookie: secret=value\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let result = check_http_response(
            "127.0.0.1".into(),
            address.port(),
            false,
            "OPTIONS".into(),
            "/health".into(),
            Some(2_000),
        )
        .await
        .unwrap();

        assert_eq!(result.status_code, 204);
        assert_eq!(result.connected_address, address.to_string());
        assert_eq!(result.cdn_provider.as_deref(), Some("Cloudflare"));
        assert!(result.headers.iter().any(|header| header.value == "[redacted]"));
        assert_eq!(result.sni, None);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn response_checker_refuses_mutating_methods_before_connecting() {
        let result = check_http_response(
            "127.0.0.1".into(),
            443,
            false,
            "POST".into(),
            "/".into(),
            Some(1_000),
        )
        .await;
        assert!(matches!(result, Err(error) if error.contains("Only GET, HEAD, and OPTIONS")));
    }

    #[tokio::test]
    async fn tcp_check_connects_to_a_local_test_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });

        let result = test_tcp("127.0.0.1".into(), address.port(), Some(2_000)).await;

        assert!(result.unwrap().contains("succeeded"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_sends_standard_request_and_reports_success() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("CONNECT example.test:443 HTTP/1.1\r\n"));
            assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            stream
                .write_all(b"HTTP/1.1 200\r\n\r\n")
                .await
                .unwrap();
        });

        let result = test_http_connect(
            "127.0.0.1".into(),
            address.port(),
            "example.test".into(),
            443,
            Some("user".into()),
            Some("pass".into()),
            None,
            Some(2_000),
        )
        .await;

        assert!(result.unwrap().contains("(HTTP/1.1 200)"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_connect_reports_proxy_authentication_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 407\r\n\r\n")
                .await
                .unwrap();
        });

        let result = test_http_connect(
            "127.0.0.1".into(),
            address.port(),
            "example.test".into(),
            443,
            None,
            None,
            None,
            Some(2_000),
        )
        .await;

        assert_eq!(result.unwrap_err(), "Proxy authentication failed (HTTP 407).");
        server.await.unwrap();
    }
}
