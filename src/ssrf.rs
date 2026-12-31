//! Refuses proxy targets that point back at the device running the proxy.
//!
//! Every target this proxy fetches comes from the caller, and on a Screenly
//! player the caller is web content rendered by the viewer. A page that names a
//! loopback target reaches services meant for the device alone — the identity
//! proxy answers with the device's credentials — and it can read the answer,
//! because the response comes back with the caller's origin allowed and every
//! header exposed.
//!
//! Reaching the rest of the network stays allowed: a player sits on a customer
//! network and content legitimately fetches hosts there. Only the device itself
//! is out of bounds, which means loopback and every address the device answers
//! on — a service bound to `0.0.0.0` is reachable through the device's own LAN
//! address just as well as through `127.0.0.1`.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};

use log::error;

use crate::error::Error;

/// Only the address matters here, never the port: it pairs with a hostname to
/// resolve it, and with an address to probe whether the device owns it. It has
/// to stay zero in what the resolver hands back, because that is the value the
/// HTTP client replaces with the port the scheme calls for - hand back 80 and
/// an https request connects to port 80.
const ANY_PORT: u16 = 0;

/// Unwraps ::ffff:a.b.c.d to the v4 address actually connected to, so the
/// std predicates below see it.
fn unmapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        address => address,
    }
}

/// `EAFNOSUPPORT`, which std gives no named `ErrorKind`. A kernel that will not
/// make a socket of this family will not connect one either, so an address in
/// that family is already out of reach and needs no refusing.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FAMILY_UNSUPPORTED: i32 = 97;
#[cfg(target_os = "windows")]
const FAMILY_UNSUPPORTED: i32 = 10047; // WSAEAFNOSUPPORT, which is what raw_os_error gives there
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
const FAMILY_UNSUPPORTED: i32 = 47;

/// True when the device answers on this address.
///
/// Binding a socket to an address only succeeds when the address belongs to one
/// of the local interfaces, which answers the question without enumerating them
/// and without going stale when a lease changes. A kernel configured with
/// `ip_nonlocal_bind` would let any address bind and make this always true, so
/// loopback is checked separately rather than relying on this alone.
///
/// Two failures mean the address is not one to refuse: `AddrNotAvailable`, which
/// is the kernel saying no interface holds it, and a family it will not give us
/// a socket for at all. Anything else answers nothing — a descriptor limit
/// reached under a burst of concurrent requests, a sandbox refusing the syscall
/// — and a check that cannot answer must not hand back "safe", or the block
/// quietly stops applying exactly when the proxy is busiest.
fn is_device_address(address: IpAddr) -> bool {
    match UdpSocket::bind(SocketAddr::new(address, ANY_PORT)) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => false,
        Err(error) if error.raw_os_error() == Some(FAMILY_UNSUPPORTED) => false,
        Err(error) => {
            error!("Cannot tell whether an address is this device's, refusing it: {error}");
            true
        }
    }
}

/// True when a proxied request must not reach this address: it is loopback, or
/// it is one the device itself answers on.
pub(crate) fn is_blocked_address(address: IpAddr) -> bool {
    is_blocked_address_with_device_check(address, is_device_address)
}

fn is_blocked_address_with_device_check(
    address: IpAddr,
    is_device: impl FnOnce(IpAddr) -> bool,
) -> bool {
    let address = unmapped(address);
    // All of 0.0.0.0/8 means this host, but only 0.0.0.0 itself is unspecified.
    address.is_loopback()
        || address.is_unspecified()
        || matches!(address, IpAddr::V4(v4) if v4.octets()[0] == 0)
        || is_device(address)
}

/// Refuses a URL that must not be fetched, naming the class of refusal and the
/// URL but never the resolved address.
///
/// A literal address is decided without a lookup; a hostname is resolved and no
/// address it answers with may name the device, so a name pointing at loopback
/// is refused as well. A hostname that does not resolve is refused, because it
/// cannot be vetted.
pub(crate) async fn check_url_blocked(url: &url::Url) -> Result<(), Error> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::BlockedTarget(format!(
            "Target scheme is not allowed: {url}"
        )));
    }

    let device_address = || {
        Err(Error::BlockedTarget(format!(
            "Target is an address of this device: {url}"
        )))
    };

    let domain = match url.host() {
        Some(url::Host::Ipv4(address)) if is_blocked_address(IpAddr::V4(address)) => {
            return device_address()
        }
        Some(url::Host::Ipv6(address)) if is_blocked_address(IpAddr::V6(address)) => {
            return device_address()
        }
        Some(url::Host::Domain(domain)) => domain,
        // A literal address this device does not answer on, or no host at all.
        _ => return Ok(()),
    };

    let mut addresses = match tokio::net::lookup_host((domain, ANY_PORT)).await {
        Ok(resolved) => resolved.peekable(),
        Err(_) => {
            return Err(Error::BlockedTarget(format!(
                "Target host does not resolve: {url}"
            )))
        }
    };

    if addresses.peek().is_none() {
        return Err(Error::BlockedTarget(format!(
            "Target host does not resolve: {url}"
        )));
    }

    if addresses.any(|address| is_blocked_address(address.ip())) {
        return device_address();
    }

    Ok(())
}

/// The resolver the HTTP client connects through, which refuses to hand back an
/// address of this device.
///
/// Vetting a URL and then letting the client look the name up again leaves a
/// window where the second answer differs from the checked one, which is all a
/// rebinding host needs. Resolving here means the addresses that were vetted
/// are exactly the addresses connected to.
pub(crate) struct PublicAddressResolver;

impl reqwest::dns::Resolve for PublicAddressResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();

        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), ANY_PORT))
                .await?
                .collect();

            if resolved
                .iter()
                .any(|address| is_blocked_address(address.ip()))
            {
                error!("Refusing to resolve a host that names this device");
                return Err(Box::new(DeviceAddress) as Box<dyn std::error::Error + Send + Sync>);
            }

            Ok(Box::new(resolved.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Returned when a name resolves to an address of this device. The message
/// deliberately names no address.
#[derive(Debug)]
pub(crate) struct DeviceAddress;

impl fmt::Display for DeviceAddress {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Target is an address of this device")
    }
}

impl std::error::Error for DeviceAddress {}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> url::Url {
        url.parse().expect("test URL should parse")
    }

    #[test]
    fn is_blocked_address_when_loopback_should_block() {
        assert!(is_blocked_address("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_loopback_outside_the_first_octet_should_block() {
        assert!(is_blocked_address("127.13.37.1".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_unspecified_should_block() {
        assert!(is_blocked_address("0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_in_this_host_range_should_block() {
        assert!(is_blocked_address("0.1.2.3".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_ipv6_loopback_should_block() {
        assert!(is_blocked_address("::1".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_ipv6_unspecified_should_block() {
        assert!(is_blocked_address("::".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_ipv4_mapped_loopback_should_block() {
        assert!(is_blocked_address("::ffff:127.0.0.1".parse().unwrap()));
    }

    // 192.0.2.0/24 is reserved for documentation, so nothing routes it and no
    // interface holds it. The bind fails with AddrNotAvailable, which is the one
    // failure that actually answers the question.
    #[test]
    fn is_device_address_when_no_interface_holds_it_should_be_false() {
        assert!(!is_device_address(
            "192.0.2.1".parse().expect("a valid address")
        ));
    }

    #[test]
    fn is_device_address_when_a_non_loopback_local_address_should_be_true() {
        let socket = UdpSocket::bind("0.0.0.0:0").expect("binding the wildcard should work");
        if socket.connect("192.0.2.1:80").is_err() {
            return; // No route off this machine, so there is no address to check.
        }
        let local = socket
            .local_addr()
            .expect("a connected socket has an address")
            .ip();
        if local.is_loopback() || local.is_unspecified() {
            return;
        }

        assert!(is_device_address(local));
        assert!(is_blocked_address(local));
    }

    #[test]
    fn is_blocked_address_when_public_should_allow() {
        assert!(!is_blocked_address("93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_ipv4_mapped_public_should_allow() {
        assert!(!is_blocked_address("::ffff:93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn is_blocked_address_when_ipv6_public_should_allow() {
        assert!(!is_blocked_address(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    // A player sits on a customer network and content there is fair game, so the
    // private ranges must stay reachable when they do not belong to this device.
    #[test]
    fn is_blocked_address_when_private_class_a_should_allow() {
        assert!(!is_blocked_address_with_device_check(
            "10.1.2.3".parse().unwrap(),
            |_| false,
        ));
    }

    #[test]
    fn is_blocked_address_when_private_class_c_should_allow() {
        assert!(!is_blocked_address_with_device_check(
            "192.168.1.1".parse().unwrap(),
            |_| false,
        ));
    }

    #[test]
    fn is_blocked_address_when_private_address_belongs_to_device_should_block() {
        assert!(is_blocked_address_with_device_check(
            "192.168.1.1".parse().unwrap(),
            |_| true,
        ));
    }

    #[test]
    fn is_blocked_address_when_ipv4_mapped_device_address_should_block() {
        let device_ipv4: IpAddr = "192.168.1.1".parse().unwrap();

        assert!(is_blocked_address_with_device_check(
            "::ffff:192.168.1.1".parse().unwrap(),
            |address| address == device_ipv4,
        ));
    }

    #[tokio::test]
    async fn check_url_blocked_when_loopback_literal_should_refuse() {
        let refusal = check_url_blocked(&parse("http://127.0.0.1:4040/api/v3/screens/"))
            .await
            .expect_err("this target must be refused");

        assert_eq!(
            refusal.to_string(),
            "Target is an address of this device: http://127.0.0.1:4040/api/v3/screens/"
        );
    }

    #[tokio::test]
    async fn check_url_blocked_when_ipv6_loopback_literal_should_refuse() {
        let refusal = check_url_blocked(&parse("http://[::1]:3030/"))
            .await
            .expect_err("this target must be refused");

        assert_eq!(
            refusal.to_string(),
            "Target is an address of this device: http://[::1]:3030/"
        );
    }

    #[tokio::test]
    async fn check_url_blocked_when_scheme_is_not_http_should_refuse() {
        let refusal = check_url_blocked(&parse("file:///etc/passwd"))
            .await
            .expect_err("this target must be refused");

        assert_eq!(
            refusal.to_string(),
            "Target scheme is not allowed: file:///etc/passwd"
        );
    }

    #[tokio::test]
    async fn check_url_blocked_when_public_literal_should_allow() {
        check_url_blocked(&parse("https://93.184.216.34/index.html"))
            .await
            .expect("a public literal must be allowed");
    }

    #[tokio::test]
    async fn check_url_blocked_when_a_name_resolves_to_loopback_should_refuse() {
        let refusal = check_url_blocked(&parse("http://localhost:4040/api/v3/screens/"))
            .await
            .expect_err("this target must be refused");

        assert_eq!(
            refusal.to_string(),
            "Target is an address of this device: http://localhost:4040/api/v3/screens/"
        );
    }

    // .invalid is reserved precisely so it never resolves anywhere.
    #[tokio::test]
    async fn check_url_blocked_when_a_name_does_not_resolve_should_refuse() {
        let refusal = check_url_blocked(&parse("http://player.invalid/api/"))
            .await
            .expect_err("this target must be refused");

        assert_eq!(
            refusal.to_string(),
            "Target host does not resolve: http://player.invalid/api/"
        );
    }

    #[tokio::test]
    async fn resolve_when_the_name_is_this_device_should_refuse() {
        use reqwest::dns::Resolve;

        let name = "localhost".parse().expect("localhost is a valid name");
        let refusal = match PublicAddressResolver.resolve(name).await {
            Err(refusal) => refusal,
            Ok(_) => panic!("a name that answers with loopback must not resolve"),
        };

        assert_eq!(refusal.to_string(), "Target is an address of this device");
    }
}
