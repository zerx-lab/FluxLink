#![no_main]
//! The SSRF guard for SSDP `LOCATION` and SOAP control URLs.
//!
//! Input: one byte selects the address that sent the SSDP reply, the rest is the URL.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use fluxlink_path::PathError;
use fluxlink_path::ports::{validate_control_url, validate_ssdp_location};
use libfuzzer_sys::fuzz_target;

const SOURCES: [IpAddr; 8] = [
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// Written without the predicates that the guard uses.
fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => match ip.octets() {
            [169, 254, 169, 254] => false,
            [10, ..] | [172, 16..=31, ..] | [192, 168, ..] | [169, 254, ..] => true,
            _ => false,
        },
        IpAddr::V6(ip) => matches!(ip.octets(), [0xfe, 0x80..=0xbf, ..] | [0xfc | 0xfd, ..]),
    }
}

/// The authority that any URL client would connect to.
fn authority(url: &str) -> &str {
    let (_, rest) = url.split_once("://").expect("accepted without a scheme");
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

fn check(url: &str, source: IpAddr) {
    match validate_ssdp_location(url, source) {
        Ok(addr) => {
            assert_eq!(addr.ip(), source);
            assert!(is_lan(source), "accepted {source}");
            assert_ne!(addr.port(), 0);
            assert!(
                url.bytes()
                    .all(|byte| byte > b' ' && byte != 0x7f && byte != b'\\')
            );

            // Only a literal address with an optional decimal port may name the host.
            let authority = authority(url);
            let port = match authority.rsplit_once(']') {
                Some((_, port)) => port.strip_prefix(':'),
                None => authority.split_once(':').map(|(_, port)| port),
            };
            assert!(
                port.is_none_or(|port| port.bytes().all(|byte| byte.is_ascii_digit())),
                "accepted port in {authority}"
            );

            let canonical = format!("http://{addr}/");
            assert_eq!(validate_ssdp_location(&canonical, source), Ok(addr));
            for other in SOURCES.into_iter().filter(|other| *other != source) {
                assert!(validate_ssdp_location(url, other).is_err());
            }
        }
        // Reported only once the URL itself is acceptable for its own host.
        Err(PathError::SsdpSourceMismatch {
            url_ip,
            udp_source_ip,
        }) => {
            assert_eq!(udp_source_ip, source);
            assert_ne!(url_ip, source);
            let addr = validate_ssdp_location(url, url_ip).expect("only the source differs");
            assert_eq!(addr.ip(), url_ip);
            assert!(is_lan(url_ip));
        }
        Err(_) => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&source, url)) = data.split_first() else {
        return;
    };
    let Ok(url) = std::str::from_utf8(url) else {
        return;
    };
    let source = SOURCES[usize::from(source) % SOURCES.len()];
    check(url, source);

    let location = SocketAddr::new(source, 1900);
    if let Ok(control) = validate_control_url(url, location) {
        assert!(is_lan(source));
        assert_eq!(control.ip(), source, "control URL left the gateway");
        assert!(!url.starts_with("//"), "network-path reference");
        if control != location {
            assert_eq!(validate_ssdp_location(url, source), Ok(control));
        }
        // A relative reference never carries a scheme or an authority of its own.
        if validate_ssdp_location(url, source).is_err() {
            assert_eq!(control, location);
            let head = url.split(['/', '?', '#']).next().unwrap_or_default();
            assert!(!head.contains(':'));
        }
    }
    assert!(validate_control_url(url, SocketAddr::new(source, 0)).is_err() || url.contains(':'));
});
