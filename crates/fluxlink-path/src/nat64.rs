//! NAT64 prefix discovery (RFC 7050) and IPv6 candidates for IPv4-only peers (RFC 6052).
//!
//! Nothing here runs by itself. The host decides when to query, on which network the result is
//! valid and when it expires.

use std::cmp::Reverse;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use fluxlink_proto::nat::{Candidate, CandidateKind, Nat64Prefix};
use tokio::time::timeout;

// IANA special-use name (RFC 7050, RFC 8880) that any DNS64 resolver answers by itself. It is
// not a control-plane domain. The root label keeps local search domains out of the lookup.
const WELL_KNOWN_NAME: &str = "ipv4only.arpa.";
/// The only addresses `ipv4only.arpa` has. An IPv6 answer therefore comes from a DNS64.
const WELL_KNOWN_ADDRESSES: [Ipv4Addr; 2] =
    [Ipv4Addr::new(192, 0, 0, 170), Ipv4Addr::new(192, 0, 0, 171)];
/// A DNS64 returns two answers per prefix.
const MAX_ANSWERS: usize = 16;
const MAX_DISCOVERY_TIME: Duration = Duration::from_secs(10);
/// `NativeEndpoint::punch` refuses longer lists.
pub(crate) const MAX_CANDIDATES: usize = 64;

/// Why no NAT64 prefix was learned.
#[derive(Debug, thiserror::Error)]
pub enum Nat64Error {
    /// The resolver failed, which includes a negative answer.
    #[error("resolving {WELL_KNOWN_NAME} failed")]
    Resolve(#[from] io::Error),
    /// The resolver did not answer in time.
    #[error("resolving {WELL_KNOWN_NAME} timed out")]
    Timeout,
    /// No answer embeds a well-known address in an RFC 6052 format: there is no usable DNS64.
    #[error("no NAT64 prefix in the answer for {WELL_KNOWN_NAME}")]
    NoPrefix,
    /// The well-known addresses occur more than once, so the prefix length is undecidable.
    #[error("ambiguous NAT64 prefix in the answer for {WELL_KNOWN_NAME}")]
    Ambiguous,
}

/// Host-injected DNS resolver for NAT64 discovery.
///
/// It must ask the DNS servers of the network whose prefix is wanted, with the "Checking
/// Disabled" bit clear. Public or encrypted resolvers elsewhere do not know that prefix.
pub trait Nat64Resolver: Send + Sync {
    /// Returns the AAAA records of `name` in the order received. Dropping the future cancels
    /// the query.
    fn resolve_aaaa(&self, name: &str) -> impl Future<Output = io::Result<Vec<Ipv6Addr>>> + Send;
}

/// Resolver of the operating system.
///
/// It may reorder answers, and a cancelled lookup occupies a blocking thread until the system
/// gives up on it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl Nat64Resolver for SystemResolver {
    async fn resolve_aaaa(&self, name: &str) -> io::Result<Vec<Ipv6Addr>> {
        Ok(tokio::net::lookup_host((name, 0))
            .await?
            .filter_map(|addr| match addr.ip() {
                IpAddr::V6(ip) => Some(ip),
                IpAddr::V4(_) => None,
            })
            .collect())
    }
}

/// Learns the NAT64 prefixes of the current network, in the order of the DNS answer.
///
/// `limit` is capped at ten seconds, and only the first 16 answers that are not IPv4-mapped
/// count. On success the list is not empty. DNS is not authenticated here: a forged answer can
/// divert synthesized candidates, whose peers still have to prove their identity.
pub async fn discover_nat64_prefixes(
    resolver: &impl Nat64Resolver,
    limit: Duration,
) -> Result<Vec<Nat64Prefix>, Nat64Error> {
    let lookup = resolver.resolve_aaaa(WELL_KNOWN_NAME);
    let mut answers = timeout(limit.min(MAX_DISCOVERY_TIME), lookup)
        .await
        .map_err(|_| Nat64Error::Timeout)??;
    answers.retain(|ip| ip.to_ipv4_mapped().is_none());
    answers.truncate(MAX_ANSWERS);
    prefixes_in(&answers)
}

fn prefixes_in(answers: &[Ipv6Addr]) -> Result<Vec<Nat64Prefix>, Nat64Error> {
    // A prefix can itself contain one well-known address. RFC 7050 section 3 then searches for
    // the other one, so an address seen twice in any answer proves nothing in the rest either.
    let unique = WELL_KNOWN_ADDRESSES.map(|ip| {
        answers
            .iter()
            .all(|answer| occurrences(*answer, ip) <= 1)
            .then_some(ip)
    });
    let mut ambiguous = unique.contains(&None);
    let mut prefixes = Vec::new();
    for answer in answers {
        match unique.map(|ip| ip.and_then(|ip| prefix_before(*answer, ip))) {
            [Some(prefix), None] | [None, Some(prefix)] => {
                if !prefixes.contains(&prefix) {
                    prefixes.push(prefix);
                }
            }
            [Some(_), Some(_)] => ambiguous = true,
            [None, None] => {}
        }
    }
    match (prefixes.is_empty(), ambiguous) {
        (false, _) => Ok(prefixes),
        (true, true) => Err(Nat64Error::Ambiguous),
        (true, false) => Err(Nat64Error::NoPrefix),
    }
}

/// The RFC 6052 formats in which `answer` represents `ip`.
fn formats(answer: Ipv6Addr, ip: Ipv4Addr) -> impl Iterator<Item = Nat64Prefix> {
    Nat64Prefix::LENGTHS
        .into_iter()
        .filter_map(move |length| Nat64Prefix::new(answer, length).ok())
        .filter(move |prefix| prefix.extract(answer) == Some(ip))
}

/// The prefix in front of `ip`. Callers make sure that `ip` occurs only once.
fn prefix_before(answer: Ipv6Addr, ip: Ipv4Addr) -> Option<Nat64Prefix> {
    formats(answer, ip).next()
}

/// Counts `ip` at every octet boundary, plus the formats that split it around bits 64 to 71.
fn occurrences(answer: Ipv6Addr, ip: Ipv4Addr) -> usize {
    let contiguous = answer
        .octets()
        .windows(4)
        .filter(|window| *window == ip.octets())
        .count();
    let split = formats(answer, ip)
        .filter(|prefix| matches!(prefix.prefix_len(), 40 | 48 | 56))
        .count();
    contiguous.saturating_add(split)
}

/// Whether the local socket can send to IPv4 destinations without translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Route {
    /// IPv4 candidates are dialed as they are.
    Available,
    /// IPv6-only network or socket: IPv4 peers are reachable only through a NAT64.
    Missing,
}

/// Appends a [`CandidateKind::Nat64Synthesized`] counterpart for each IPv4 candidate of a peer.
///
/// Does nothing if `route` is [`Ipv4Route::Available`]. Every prefix is applied in order, as
/// RFC 7050 requires, to the candidates in descending priority until the list has the 64 entries
/// that a punch accepts. Existing entries stay in place, and an address already listed is not
/// added again. A counterpart keeps port and priority. It is not marked reachable, because
/// nobody probed the path through the translator.
pub fn add_nat64_candidates(
    candidates: &mut Vec<Candidate>,
    prefixes: &[Nat64Prefix],
    route: Ipv4Route,
) {
    if route == Ipv4Route::Available || prefixes.is_empty() {
        return;
    }
    let mut sources: Vec<_> = candidates
        .iter()
        .filter_map(|candidate| match candidate.addr.ip().to_canonical() {
            // Punching ignores port zero and an IPv4 address with an IPv6 source lock.
            IpAddr::V4(ip) if candidate.addr.port() != 0 && candidate.local_source_v6.is_none() => {
                Some((
                    candidate.priority,
                    candidate.verified_reachable,
                    ip,
                    candidate.addr.port(),
                ))
            }
            _ => None,
        })
        .collect();
    sources.sort_by_key(|(priority, verified, ..)| Reverse((*priority, *verified)));
    for (priority, _, ip, port) in sources {
        for prefix in prefixes {
            if candidates.len() >= MAX_CANDIDATES {
                return;
            }
            let Some(ip) = prefix.synthesize(ip) else {
                continue;
            };
            // Flow label and zone do not distinguish punch destinations.
            if candidates
                .iter()
                .any(|known| known.addr.ip() == IpAddr::V6(ip) && known.addr.port() == port)
            {
                continue;
            }
            candidates.push(Candidate {
                kind: CandidateKind::Nat64Synthesized,
                addr: SocketAddr::new(ip.into(), port),
                local_source_v6: None,
                priority,
                verified_reachable: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::sync::Mutex;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const PATIENCE: Duration = Duration::from_secs(5);

    struct Answers(Vec<Ipv6Addr>);

    impl Nat64Resolver for Answers {
        fn resolve_aaaa(&self, _: &str) -> impl Future<Output = io::Result<Vec<Ipv6Addr>>> + Send {
            ready(Ok(self.0.clone()))
        }
    }

    async fn discover(answers: &[&str]) -> Result<Vec<Nat64Prefix>, Box<dyn std::error::Error>> {
        let answers = answers
            .iter()
            .map(|ip| ip.parse())
            .collect::<Result<_, _>>()?;
        Ok(discover_nat64_prefixes(&Answers(answers), PATIENCE).await?)
    }

    async fn failure(answers: &[&str]) -> Result<Nat64Error, Box<dyn std::error::Error>> {
        match discover(answers).await {
            Ok(prefixes) => Err(format!("unexpected prefixes {prefixes:?}").into()),
            Err(error) => Ok(*error.downcast::<Nat64Error>()?),
        }
    }

    fn prefix(network: &str, length: u8) -> Result<Nat64Prefix, Box<dyn std::error::Error>> {
        Ok(Nat64Prefix::new(network.parse()?, length)?)
    }

    fn candidate(addr: &str, priority: u32) -> Result<Candidate, Box<dyn std::error::Error>> {
        Ok(Candidate {
            kind: CandidateKind::ServerReflexive,
            addr: addr.parse()?,
            local_source_v6: None,
            priority,
            verified_reachable: true,
        })
    }

    fn synthesized(addr: &str, priority: u32) -> Result<Candidate, Box<dyn std::error::Error>> {
        Ok(Candidate {
            kind: CandidateKind::Nat64Synthesized,
            verified_reachable: false,
            ..candidate(addr, priority)?
        })
    }

    #[tokio::test]
    async fn discovers_every_prefix_length_from_either_address() -> TestResult {
        for expected in [
            prefix("2001:db8::", 32)?,
            prefix("2001:db8:100::", 40)?,
            prefix("2001:db8:122::", 48)?,
            prefix("2001:db8:122:300::", 56)?,
            prefix("2001:db8:122:344::", 64)?,
            prefix("2001:db8:122:344::", 96)?,
            Nat64Prefix::WELL_KNOWN,
        ] {
            let both = WELL_KNOWN_ADDRESSES.map(|ip| expected.embed(ip));
            for answers in [both.to_vec(), both.into_iter().rev().take(1).collect()] {
                let found = discover_nat64_prefixes(&Answers(answers), PATIENCE).await?;
                assert_eq!(found, [expected]);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn several_prefixes_keep_the_answer_order() -> TestResult {
        assert_eq!(
            discover(&[
                "2001:db8:1::192.0.0.171",
                "64:ff9b::192.0.0.170",
                "2001:db8:1::192.0.0.170",
                "2001:db8:ffff::1",
                "64:ff9b::192.0.0.171",
            ])
            .await?,
            [prefix("2001:db8:1::", 96)?, Nat64Prefix::WELL_KNOWN]
        );
        Ok(())
    }

    #[tokio::test]
    async fn answers_without_an_embedded_address_are_no_prefix() -> TestResult {
        for answers in [
            &[][..],
            // A hijacking resolver answers every name.
            &["2001:db8::1", "2001:db8::192.0.0.172"],
            // IPv4-mapped and IPv4-compatible forms.
            &["::ffff:192.0.0.170", "::ffff:192.0.0.171"],
            &["::192.0.0.170"],
            // An octet boundary, but not one of RFC 6052.
            &["2001:db8::c000:aa:0"],
            // The formats /64, /48 and /96 with a nonzero u octet.
            &["2001:db8:122:344:1c0:0:aa00:0"],
            &["2001:db8:122:c000:100:aa00::"],
            &["2001:db8:122:344:100:0:192.0.0.170"],
        ] {
            let error = failure(answers).await?;
            assert!(
                matches!(error, Nat64Error::NoPrefix),
                "{answers:?}: {error}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn repeated_address_defers_to_the_other_one() -> TestResult {
        // This /96 contains 192.0.0.170 where a /32 would embed it.
        let inside = "2001:db8:c000:aa::192.0.0.170";
        let other = "2001:db8:c000:aa::192.0.0.171";
        let expected = [prefix("2001:db8:c000:aa::", 96)?];
        assert_eq!(discover(&[inside, other]).await?, expected);
        assert_eq!(discover(&[other, inside]).await?, expected);

        // Either answer alone fits two prefixes.
        for answers in [[inside], [other]] {
            let error = failure(&answers).await?;
            assert!(matches!(error, Nat64Error::Ambiguous), "{error}");
        }
        // The second instance counts at any octet boundary and split around the u octet.
        for repeated in [
            "2001:db8:c0:0:aa:0:192.0.0.170",
            "2001:dc0:0:aa00::192.0.0.170",
            "2001:db8:0:c000:0:aa00:192.0.0.170",
        ] {
            let error = failure(&[repeated]).await?;
            assert!(
                matches!(error, Nat64Error::Ambiguous),
                "{repeated}: {error}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn mapped_answers_do_not_use_up_the_answer_limit() -> TestResult {
        let mapped = Ipv4Addr::new(192, 0, 0, 170).to_ipv6_mapped();
        let filler: Ipv6Addr = "2001:db8::1".parse()?;
        let wanted: Ipv6Addr = "64:ff9b::192.0.0.170".parse()?;

        let mut answers = vec![mapped; 100];
        answers.extend([filler; MAX_ANSWERS - 1]);
        answers.push(wanted);
        assert_eq!(
            discover_nat64_prefixes(&Answers(answers.clone()), PATIENCE).await?,
            [Nat64Prefix::WELL_KNOWN]
        );

        answers.insert(0, filler);
        assert!(matches!(
            discover_nat64_prefixes(&Answers(answers), PATIENCE).await,
            Err(Nat64Error::NoPrefix)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn silent_and_failing_resolvers_are_reported() -> TestResult {
        struct Silent;
        impl Nat64Resolver for Silent {
            async fn resolve_aaaa(&self, _: &str) -> io::Result<Vec<Ipv6Addr>> {
                pending().await
            }
        }
        struct Failing(Mutex<Vec<String>>);
        impl Nat64Resolver for Failing {
            fn resolve_aaaa(
                &self,
                name: &str,
            ) -> impl Future<Output = io::Result<Vec<Ipv6Addr>>> + Send {
                ready(Err(match self.0.lock() {
                    Ok(mut names) => {
                        names.push(name.to_owned());
                        io::ErrorKind::NotFound.into()
                    }
                    Err(_) => io::Error::other("poisoned"),
                }))
            }
        }

        assert!(matches!(
            discover_nat64_prefixes(&Silent, Duration::from_millis(10)).await,
            Err(Nat64Error::Timeout)
        ));
        let failing = Failing(Mutex::default());
        assert!(matches!(
            discover_nat64_prefixes(&failing, PATIENCE).await,
            Err(Nat64Error::Resolve(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        assert_eq!(
            failing.0.into_inner().map_err(|_| "poisoned")?,
            ["ipv4only.arpa."]
        );
        Ok(())
    }

    #[tokio::test]
    async fn system_resolver_returns_only_ipv6() -> TestResult {
        // Literals are parsed without a DNS query.
        assert_eq!(
            SystemResolver.resolve_aaaa("::1").await?,
            [Ipv6Addr::LOCALHOST]
        );
        assert_eq!(
            SystemResolver.resolve_aaaa("127.0.0.1").await?,
            [] as [Ipv6Addr; 0]
        );
        Ok(())
    }

    #[test]
    fn extension_requires_a_missing_route_and_a_prefix() -> TestResult {
        let original = vec![candidate("1.1.1.1:4000", 100)?];
        let mut candidates = original.clone();
        add_nat64_candidates(
            &mut candidates,
            &[Nat64Prefix::WELL_KNOWN],
            Ipv4Route::Available,
        );
        assert_eq!(candidates, original);
        add_nat64_candidates(&mut candidates, &[], Ipv4Route::Missing);
        assert_eq!(candidates, original);
        Ok(())
    }

    #[test]
    fn extension_synthesizes_eligible_ipv4_by_priority() -> TestResult {
        let operator = prefix("2001:db8:122:344::", 64)?;
        let mut locked = candidate("1.1.1.4:4000", 90)?;
        locked.local_source_v6 = Some("2001:db8::1".parse()?);
        let original = vec![
            candidate("1.1.1.1:4000", 100)?,
            candidate("[2001:db8::7]:4000", 126)?,
            candidate("192.168.1.2:4001", 126)?,
            candidate("[::ffff:1.1.1.3]:4002", 90)?,
            candidate("127.0.0.1:4000", 90)?,
            candidate("1.1.1.2:0", 90)?,
            locked,
        ];
        let mut candidates = original.clone();
        let prefixes = [Nat64Prefix::WELL_KNOWN, operator];
        add_nat64_candidates(&mut candidates, &prefixes, Ipv4Route::Missing);

        let (kept, added) = candidates
            .split_at_checked(original.len())
            .ok_or("candidates were removed")?;
        assert_eq!(kept, original);
        assert_eq!(
            added,
            [
                // The Well-Known Prefix must not carry the private address.
                synthesized("[2001:db8:122:344:c0:a801:200:0]:4001", 126)?,
                synthesized("[64:ff9b::1.1.1.1]:4000", 100)?,
                synthesized("[2001:db8:122:344:1:101:100:0]:4000", 100)?,
                synthesized("[64:ff9b::1.1.1.3]:4002", 90)?,
                synthesized("[2001:db8:122:344:1:101:300:0]:4002", 90)?,
            ]
        );

        let extended = candidates.clone();
        add_nat64_candidates(&mut candidates, &prefixes, Ipv4Route::Missing);
        assert_eq!(candidates, extended, "a second call adds nothing");
        Ok(())
    }

    #[test]
    fn extension_skips_known_addresses() -> TestResult {
        let original = vec![
            candidate("1.1.1.1:4000", 100)?,
            candidate("1.1.1.1:4000", 90)?,
            candidate("1.1.1.1:4001", 80)?,
            // The peer already advertised this translation.
            candidate("[64:ff9b::1.1.1.1]:4000", 70)?,
        ];
        let mut candidates = original.clone();
        add_nat64_candidates(
            &mut candidates,
            &[Nat64Prefix::WELL_KNOWN],
            Ipv4Route::Missing,
        );
        let mut expected = original;
        expected.push(synthesized("[64:ff9b::1.1.1.1]:4001", 80)?);
        assert_eq!(candidates, expected);
        Ok(())
    }

    #[test]
    fn extension_stops_at_the_punch_input_limit() -> TestResult {
        let mut original = Vec::new();
        for port in 1..=62 {
            original.push(candidate(&format!("1.1.1.1:{port}"), port)?);
        }
        let mut candidates = original.clone();
        add_nat64_candidates(
            &mut candidates,
            &[Nat64Prefix::WELL_KNOWN],
            Ipv4Route::Missing,
        );
        assert_eq!(candidates.len(), MAX_CANDIDATES);
        assert_eq!(
            candidates.get(62..),
            Some(
                &[
                    synthesized("[64:ff9b::1.1.1.1]:62", 62)?,
                    synthesized("[64:ff9b::1.1.1.1]:61", 61)?,
                ][..]
            )
        );

        // An oversized list is left for the punch to refuse.
        for port in 63..=65 {
            original.push(candidate(&format!("1.1.1.1:{port}"), port)?);
        }
        let mut oversized = original.clone();
        add_nat64_candidates(
            &mut oversized,
            &[Nat64Prefix::WELL_KNOWN],
            Ipv4Route::Missing,
        );
        assert_eq!(oversized, original);
        Ok(())
    }
}
