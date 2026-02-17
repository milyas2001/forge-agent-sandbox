// FORGE Network Firewall - HTTP Parser
// Parses HTTP method, path, host header, and content-type from raw packet data.
// Designed for packet-level inspection in the firewall pipeline.

use std::str;
use tracing::debug;

/// Parsed HTTP request information extracted from packet data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    /// HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS).
    pub method: HttpMethod,
    /// Request path (e.g., "/v1/chat/completions").
    pub path: String,
    /// HTTP version string.
    pub version: String,
    /// Host header value.
    pub host: Option<String>,
    /// Content-Type header value.
    pub content_type: Option<String>,
    /// Content-Length header value.
    pub content_length: Option<usize>,
    /// Authorization header presence (not the value, for security).
    pub has_auth: bool,
    /// User-Agent header value.
    pub user_agent: Option<String>,
}

/// HTTP methods recognized by the firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    GET,
    POST,
    PUT,
    DELETE,
    PATCH,
    HEAD,
    OPTIONS,
    CONNECT,
    TRACE,
    Unknown,
}

impl HttpMethod {
    /// Parse an HTTP method from a string.
    pub fn from_str(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "GET" => HttpMethod::GET,
            "POST" => HttpMethod::POST,
            "PUT" => HttpMethod::PUT,
            "DELETE" => HttpMethod::DELETE,
            "PATCH" => HttpMethod::PATCH,
            "HEAD" => HttpMethod::HEAD,
            "OPTIONS" => HttpMethod::OPTIONS,
            "CONNECT" => HttpMethod::CONNECT,
            "TRACE" => HttpMethod::TRACE,
            _ => HttpMethod::Unknown,
        }
    }

    /// Convert to string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::GET => "GET",
            HttpMethod::POST => "POST",
            HttpMethod::PUT => "PUT",
            HttpMethod::DELETE => "DELETE",
            HttpMethod::PATCH => "PATCH",
            HttpMethod::HEAD => "HEAD",
            HttpMethod::OPTIONS => "OPTIONS",
            HttpMethod::CONNECT => "CONNECT",
            HttpMethod::TRACE => "TRACE",
            HttpMethod::Unknown => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Parse result with detailed error information.
#[derive(Debug)]
pub enum ParseResult {
    /// Successfully parsed HTTP request.
    Ok(HttpRequestInfo),
    /// Data is not an HTTP request (may be TLS, binary, etc.).
    NotHttp,
    /// Incomplete data -- need more bytes.
    Incomplete,
    /// Malformed HTTP request.
    Malformed(String),
}

/// Parse raw packet data into HTTP request information.
/// Handles TCP payload (after IP/TCP headers have been stripped).
pub fn parse_http_request(data: &[u8]) -> ParseResult {
    // Need at least a method + space + path + space + version + CRLF
    if data.len() < 16 {
        return ParseResult::Incomplete;
    }

    // Convert to string (HTTP headers are ASCII)
    let text = match str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => {
            // Try to parse just the first part as ASCII
            let valid_end = data.iter().position(|&b| b > 127).unwrap_or(data.len());
            if valid_end < 16 {
                return ParseResult::NotHttp;
            }
            match str::from_utf8(&data[..valid_end]) {
                Ok(s) => s,
                Err(_) => return ParseResult::NotHttp,
            }
        }
    };

    // Check if it looks like an HTTP request
    let first_line_end = match text.find("\r\n") {
        Some(pos) => pos,
        None => match text.find('\n') {
            Some(pos) => pos,
            None => return ParseResult::Incomplete,
        },
    };

    let request_line = &text[..first_line_end];
    let parts: Vec<&str> = request_line.splitn(3, ' ').collect();

    if parts.len() != 3 {
        return ParseResult::NotHttp;
    }

    let method = HttpMethod::from_str(parts[0]);
    if matches!(method, HttpMethod::Unknown) {
        return ParseResult::NotHttp;
    }

    let path = parts[1].to_string();
    let version = parts[2].to_string();

    if !version.starts_with("HTTP/") {
        return ParseResult::Malformed("Invalid HTTP version".to_string());
    }

    // Parse headers
    let mut host = None;
    let mut content_type = None;
    let mut content_length = None;
    let mut has_auth = false;
    let mut user_agent = None;

    let header_section = &text[first_line_end..];
    for line in header_section.split('\n') {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            break; // End of headers
        }

        if let Some(colon_pos) = line.find(':') {
            let header_name = line[..colon_pos].trim().to_lowercase();
            let header_value = line[colon_pos + 1..].trim();

            match header_name.as_str() {
                "host" => host = Some(header_value.to_string()),
                "content-type" => content_type = Some(header_value.to_string()),
                "content-length" => content_length = header_value.parse().ok(),
                "authorization" => has_auth = true,
                "user-agent" => user_agent = Some(header_value.to_string()),
                _ => {}
            }
        }
    }

    let info = HttpRequestInfo {
        method,
        path,
        version,
        host,
        content_type,
        content_length,
        has_auth,
        user_agent,
    };

    debug!(
        method = %info.method,
        path = %info.path,
        host = ?info.host,
        "Parsed HTTP request"
    );

    ParseResult::Ok(info)
}

/// Extract the TCP payload from an IP packet.
/// Returns None if the packet is not TCP or is too short.
pub fn extract_tcp_payload(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 20 {
        return None;
    }

    // Check IP version (must be IPv4)
    let version = (packet[0] >> 4) & 0x0f;
    if version != 4 {
        return None;
    }

    let ip_header_len = ((packet[0] & 0x0f) as usize) * 4;
    if ip_header_len < 20 || packet.len() < ip_header_len {
        return None;
    }

    // Check protocol (must be TCP = 6)
    let protocol = packet[9];
    if protocol != 6 {
        return None;
    }

    // Parse TCP header
    let tcp_start = ip_header_len;
    if packet.len() < tcp_start + 20 {
        return None;
    }

    let tcp_header_len = (((packet[tcp_start + 12] >> 4) & 0x0f) as usize) * 4;
    let payload_start = tcp_start + tcp_header_len;

    if payload_start >= packet.len() {
        return None;
    }

    Some(&packet[payload_start..])
}

/// Quick check if data looks like it could be an HTTP request.
/// Used for fast pre-filtering before full parsing.
pub fn is_likely_http(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    matches!(
        &data[..4],
        b"GET " | b"POST" | b"PUT " | b"DELE" | b"PATC" | b"HEAD" | b"OPTI" | b"CONN" | b"TRAC"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_get_request() {
        let data = b"GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\nAuthorization: Bearer sk-xxx\r\n\r\n";
        match parse_http_request(data) {
            ParseResult::Ok(info) => {
                assert_eq!(info.method, HttpMethod::GET);
                assert_eq!(info.path, "/v1/models");
                assert_eq!(info.host, Some("api.openai.com".to_string()));
                assert!(info.has_auth);
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_post_request() {
        let data = b"POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n";
        match parse_http_request(data) {
            ParseResult::Ok(info) => {
                assert_eq!(info.method, HttpMethod::POST);
                assert_eq!(info.path, "/v1/chat/completions");
                assert_eq!(
                    info.content_type,
                    Some("application/json".to_string())
                );
                assert_eq!(info.content_length, Some(42));
            }
            other => panic!("Expected Ok, got {:?}", other),
        }
    }

    #[test]
    fn test_not_http() {
        let data = b"\x16\x03\x01\x00\xf1"; // TLS ClientHello
        match parse_http_request(data) {
            ParseResult::NotHttp => {}
            other => panic!("Expected NotHttp, got {:?}", other),
        }
    }

    #[test]
    fn test_incomplete() {
        let data = b"GET /";
        match parse_http_request(data) {
            ParseResult::Incomplete => {}
            other => panic!("Expected Incomplete, got {:?}", other),
        }
    }

    #[test]
    fn test_is_likely_http() {
        assert!(is_likely_http(b"GET /path HTTP/1.1"));
        assert!(is_likely_http(b"POST /path HTTP/1.1"));
        assert!(!is_likely_http(b"\x16\x03\x01"));
        assert!(!is_likely_http(b""));
    }

    #[test]
    fn test_http_method_display() {
        assert_eq!(HttpMethod::GET.as_str(), "GET");
        assert_eq!(HttpMethod::POST.as_str(), "POST");
        assert_eq!(HttpMethod::DELETE.as_str(), "DELETE");
    }
}
