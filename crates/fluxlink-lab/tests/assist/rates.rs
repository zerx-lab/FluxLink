//! Transfers over an emulated path with a bottleneck, in real time. The paths are slow enough
//! that a build without optimization keeps up with them.

use std::collections::VecDeque;
use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fluxlink_path::native::NativeSession;
use fluxlink_path::{CongestionControl, PeerConnConfig};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::assist::{AssistClaims, FetchRequest, ResourceHash};
use fluxlink_proto::ticket::PeerId;
use fluxlink_xfer::assist::{
    AssistError, AssistOrigin, AssistSession, OriginBody, OriginFailed, OriginRefusal, Reservation,
    reserve,
};
use tokio::time::{sleep, timeout};

use super::link::{Link, LinkSpec};
use super::{
    Bytes, HELPER, Host, LAST, LIMIT, MIB, Origin, PLAIN, PROMPT, REQUESTER, TAIL, TestResult,
    collect, grant_file, with_helper,
};

const PIECE: usize = 64 * 1024;

fn request(blocks: u32) -> FetchRequest {
    FetchRequest {
        total_bytes: u64::from(blocks) * MIB as u64,
        blocks: 0..blocks,
        version: Bytes::from_static(PLAIN),
        resource: Bytes::from_static(b"file"),
    }
}

/// Connects through `link` for the file with this number. The requester's session comes first.
async fn dial(
    near: &Host,
    far: &Host,
    link: &Link,
    file: u8,
) -> TestResult<(NativeSession, NativeSession)> {
    let ticket = grant_file(file, file, near.peer, far.peer, file.saturating_add(60))?;
    let connecting = async {
        tokio::try_join!(
            near.endpoint.connect(link.address(), far.peer, ticket),
            far.endpoint.accept()
        )
    };
    Ok(Box::pin(timeout(LIMIT, connecting)).await??)
}

/// Always has the next piece, so only the path sets the rate.
struct Endless(Bytes);

impl AssistOrigin for Endless {
    type Body = Self;

    fn open(
        &self,
        _: &AssistClaims,
        _: &FetchRequest,
    ) -> impl Future<Output = Result<Self, OriginRefusal>> + Send {
        ready(Ok(Self(self.0.clone())))
    }
}

impl OriginBody for Endless {
    fn next(&mut self) -> impl Future<Output = Result<Option<Bytes>, OriginFailed>> + Send {
        ready(Ok(Some(self.0.clone())))
    }
}

/// Payload per second that one helper brings over `spec`, after slow start.
async fn one_helper(congestion: CongestionControl, spec: LinkSpec) -> TestResult<f64> {
    const STARTUP: Duration = Duration::from_secs(3);
    const SAMPLE: Duration = Duration::from_secs(5);
    let config = PeerConnConfig {
        congestion,
        ..PeerConnConfig::default()
    };
    let near = Host::with(REQUESTER, config.clone())?;
    let far = Host::with(HELPER, config)?;
    let link = Link::start(spec, far.endpoint.local_addr()?)?;
    let (asking, serving) = dial(&near, &far, &link, 1).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let origin = Endless(vec![7; PIECE].into());
    let measure = async {
        // More than the path can carry in this time.
        let mut stream = requester.fetch(request(1024)).await?;
        let start = Instant::now();
        let mut bytes = 0;
        while let Some(received) = stream.next().await? {
            let passed = start.elapsed();
            if passed >= STARTUP + SAMPLE {
                return TestResult::Ok(f64::from(bytes) / SAMPLE.as_secs_f64());
            }
            if passed >= STARTUP {
                bytes += u32::try_from(received.data.len())?;
            }
        }
        Err("the file was too short".into())
    };
    tokio::select! {
        served = helper.serve(&origin) => Err(format!("serving ended: {served:?}").into()),
        rate = Box::pin(timeout(LIMIT, measure)) => rate?,
    }
}

/// Runs on a thread of its own, so that no other transfer takes its processor time.
async fn alone(congestion: CongestionControl, spec: LinkSpec) -> TestResult<f64> {
    let run = async move {
        let rate = one_helper(congestion, spec).await;
        rate.map_err(|error| error.to_string())
    };
    Ok(tokio::spawn(run).await??)
}

#[tokio::test(flavor = "multi_thread")]
async fn one_helper_fills_a_long_path_that_loses_packets() -> TestResult {
    const RATE: u32 = 3_000_000;
    let spec = LinkSpec {
        rate: RATE.into(),
        round_trip: Duration::from_millis(100),
        queue: Duration::from_millis(100),
        loss: 10_000,
    };
    // Each has a path of its own.
    let (bbr, cubic) = tokio::try_join!(
        alone(CongestionControl::Bbr, spec),
        alone(CongestionControl::Standard, spec)
    )?;
    let share = |rate: f64| 100.0 * rate / f64::from(RATE);
    println!(
        "share of the path at 100 ms and 1 % loss: BBR {:.0} %, CUBIC {:.0} %",
        share(bbr),
        share(cubic)
    );
    // Usually 75 to 90 %, against 5 % for CUBIC. The margin is for machines under load.
    assert!(share(bbr) >= 50.0, "BBR reached {:.1} %", share(bbr));
    Ok(())
}

/// Gives every file a connection of its own with the same `rate`. Reads ahead as far as the
/// budget allows.
struct Eager {
    peer: PeerId,
    piece: Bytes,
    start: Instant,
    rate: u64,
}

struct EagerBody<'a> {
    origin: &'a Eager,
    claims: AssistClaims,
    read: u64,
    size: u64,
    ahead: VecDeque<Reservation<'static>>,
}

impl EagerBody<'_> {
    /// Takes one piece from the origin, if it has arrived. The first one is there at once.
    fn read(&mut self) -> bool {
        let millis = u64::try_from(self.origin.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let arrived = self.read <= self.origin.rate.saturating_mul(millis) / 1_000;
        if arrived {
            self.read += PIECE as u64;
        }
        arrived
    }
}

impl<'a> AssistOrigin for &'a Eager {
    type Body = EagerBody<'a>;

    fn open(
        &self,
        claims: &AssistClaims,
        request: &FetchRequest,
    ) -> impl Future<Output = Result<EagerBody<'a>, OriginRefusal>> + Send {
        ready(Ok(EagerBody {
            origin: self,
            claims: *claims,
            read: 0,
            size: request.total_bytes,
            ahead: VecDeque::new(),
        }))
    }
}

impl OriginBody for EagerBody<'_> {
    async fn next(&mut self) -> Result<Option<Bytes>, OriginFailed> {
        while self.read < self.size
            && let Some(room) = reserve(self.origin.peer, self.claims.resource, PIECE as u64)
            && self.read()
        {
            self.ahead.push_back(room);
        }
        if self.ahead.pop_front().is_none() {
            if self.read >= self.size {
                return Ok(None);
            }
            while !self.read() {
                sleep(Duration::from_millis(1)).await;
            }
        }
        Ok(Some(self.origin.piece.clone()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_files_of_one_requester_start_at_once_and_progress_evenly() -> TestResult {
    const FILES: u8 = 50;
    const BLOCKS: u32 = 2;
    const UPLINK: u64 = 5_000_000;
    /// All files together. The average file has a quarter of its size then.
    const ENOUGH: u64 = FILES as u64 * BLOCKS as u64 * MIB as u64 / 4;
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    // All sessions share one uplink.
    let spec = LinkSpec {
        rate: UPLINK,
        round_trip: Duration::from_millis(20),
        queue: Duration::from_millis(200),
        loss: 0,
    };
    let link = Link::start(spec, far.endpoint.local_addr()?)?;
    let mut sessions = Vec::new();
    for file in 1..=FILES {
        sessions.push(dial(&near, &far, &link, file).await?);
    }
    // The first file has already read ahead as far as it may.
    let first = ResourceHash::new([1; 32])?;
    let ahead: Vec<_> = std::iter::from_fn(|| reserve(near.peer, first, MIB as u64)).collect();
    assert!(!ahead.is_empty());
    let origin = Arc::new(Eager {
        peer: near.peer,
        piece: vec![7; PIECE].into(),
        start: Instant::now(),
        rate: 2 * UPLINK / u64::from(FILES),
    });
    let total = Arc::new(AtomicU64::new(0));
    let mut files = Vec::new();
    for (asking, serving) in sessions {
        let (origin, total) = (Arc::clone(&origin), Arc::clone(&total));
        files.push(tokio::spawn(async move {
            let fetched = one_of_many(&asking, &serving, &origin, &total, ENOUGH, BLOCKS).await;
            fetched.map_err(|error| error.to_string())
        }));
    }
    let mut results = Vec::new();
    for file in files {
        results.push(timeout(LIMIT, file).await???);
    }
    let slowest = results.iter().map(|(started, _)| *started).max();
    let least = results.iter().map(|(_, bytes)| *bytes).min();
    let most = results.iter().map(|(_, bytes)| *bytes).max();
    let average = ENOUGH / u64::from(FILES);
    println!("last start after {slowest:?}, {least:?} to {most:?} bytes, average {average}");
    assert!(slowest < Some(Duration::from_secs(2)), "{slowest:?}");
    assert!(least > Some(average / 4), "{least:?} of {average}");
    drop(ahead);
    Ok(())
}

/// When the file started, and what it had once all files together had `enough`.
async fn one_of_many(
    asking: &NativeSession,
    serving: &NativeSession,
    origin: &Eager,
    total: &AtomicU64,
    enough: u64,
    blocks: u32,
) -> TestResult<(Duration, u64)> {
    let (requester, helper) = (AssistSession::new(asking)?, AssistSession::new(serving)?);
    let fetching = async {
        // Fails if the helper is busy.
        let mut stream = requester.fetch(request(blocks)).await?;
        let started = origin.start.elapsed();
        let mut bytes = 0;
        while total.load(Ordering::Relaxed) < enough
            && let Some(received) = stream.next().await?
        {
            bytes += received.data.len() as u64;
            total.fetch_add(received.data.len() as u64, Ordering::Relaxed);
        }
        TestResult::Ok((started, bytes))
    };
    tokio::select! {
        served = helper.serve(&origin) => Err(format!("serving ended: {served:?}").into()),
        result = fetching => result,
    }
}

/// The whole block fits into the send buffer, from which it needs two seconds to leave.
#[tokio::test]
async fn data_that_never_left_the_send_buffer_is_neither_counted_nor_sent_later() -> TestResult {
    let spec = LinkSpec {
        rate: 500_000,
        round_trip: Duration::from_millis(20),
        queue: Duration::from_millis(100),
        loss: 0,
    };
    for requester_stops in [true, false] {
        let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
        let link = Link::start(spec, far.endpoint.local_addr()?)?;
        let (asking, serving) = dial(&near, &far, &link, 5).await?;
        let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
        let origin = Origin::plain();
        let mut received = 0;
        let rest = with_helper(&helper, &origin, async {
            let mut stream = requester.fetch(super::request(0..1, PLAIN)).await?;
            received += stream.next().await?.ok_or("no data")?.data.len();
            // The reply is finished now, and waits for its delivery.
            timeout(PROMPT, origin.closed.notified()).await?;
            if !requester_stops {
                return Ok(Some(stream));
            }
            stream.truncate();
            received += collect(&requester, LAST, PLAIN).await?.len();
            assert!(received > TAIL);
            Ok(None)
        })
        .await?;
        // The helper has dropped its replies, but the session goes on.
        if let Some(mut stream) = rest {
            let error = loop {
                match timeout(PROMPT, stream.next()).await? {
                    Ok(Some(more)) => received += more.data.len(),
                    Ok(None) => return Err("the reply was still sent".into()),
                    Err(error) => break error,
                }
            };
            assert!(
                matches!(error, AssistError::RemoteReset(AppErrorCode::Unavailable)),
                "{error}"
            );
        }
        let sent = helper.finish(None).sent_bytes;
        println!("{received} bytes received, {sent} counted");
        assert!(sent >= received as u64, "{sent} of {received} bytes");
        assert!(sent < MIB as u64 / 2, "{sent} bytes had no time to leave");
    }
    Ok(())
}
