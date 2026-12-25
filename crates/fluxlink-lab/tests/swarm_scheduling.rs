//! Request pipelining, source selection and last-range races of the download
//! coordinator, over real QUIC sessions with on-disk staging and Bao proofs.

#[path = "cooperative/network.rs"]
mod network;

use std::cell::Cell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::num::NonZeroU64;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use fluxlink_path::native::{Content, NativeStream};
use fluxlink_path::rpk::Identity;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::{ContentBinding, PeerId};
use fluxlink_xfer::availability::Availability;
use fluxlink_xfer::stream::{StreamError, set_download_budget, set_upload_budget};
use fluxlink_xfer::swarm::{Exchange, Options, Progress, Swarm, SwarmError};
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, DownloadTask, PartialSeed, RANGE_REQUEST_WIRE_LEN, RangeLease,
    RangeRequest, RootTrust, XferError, compute_outboard, encode_validated_range,
};
use network::Network;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, sleep_until, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);
/// The fixture file spans eight groups, the last one short.
const GROUPS: u64 = 8;
/// Requests that a peer of a known rate holds on a path too short to need more.
const DEPTH: usize = 4;
/// Groups of a file that one request can cover, and that fills the smallest budget.
const LARGE: u64 = 256;
/// Longer than any test, so that no hedge interferes.
const NEVER: Duration = Duration::from_secs(60);
/// Far longer than a round trip here. A peer that takes this long for its first reply shows a
/// rate at which the path holds next to nothing, so it gets exactly [`DEPTH`] requests.
const FIRST_REPLY: Duration = Duration::from_millis(20);

type Asked<'a> = (NativeStream<'a>, RangeRequest);
type Running<'a> = Pin<Box<dyn Future<Output = TestResult> + 'a>>;

fn options(groups_per_request: u32, hedge_after: Duration) -> Options {
    Options {
        groups_per_request,
        hedge_after,
        ..Options::default()
    }
}

fn window(sequence: u64, groups: Range<u64>) -> Availability {
    Availability {
        sequence,
        ranges: std::iter::once(groups).collect(),
    }
}

fn whole(sequence: u64) -> Availability {
    window(sequence, 0..GROUPS)
}

async fn read_request(mut stream: NativeStream<'_>) -> TestResult<Asked<'_>> {
    assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
    let wire = stream.read_to_end(RANGE_REQUEST_WIRE_LEN).await?;
    Ok((stream, RangeRequest::decode(&wire)?))
}

async fn asked<'s>(remote: &Content<'s>) -> TestResult<Asked<'s>> {
    read_request(remote.accept_bi().await?).await
}

async fn answer((mut stream, request): Asked<'_>, data: &[u8]) -> TestResult {
    let (_, index) = compute_outboard(data)?;
    stream
        .write_bytes(encode_validated_range(data, &index, &request)?)
        .await?;
    Ok(stream.finish()?)
}

/// Like [`answer`], for tests that encode many replies with one index.
async fn send(mut stream: NativeStream<'_>, reply: &[u8]) -> TestResult {
    stream.write_all(reply).await?;
    Ok(stream.finish()?)
}

/// Drive all futures to their end, or to the first error.
async fn join_all(mut running: Vec<Running<'_>>) -> TestResult {
    poll_fn(|cx| {
        let mut failed = None;
        running.retain_mut(|one| match one.as_mut().poll(cx) {
            Poll::Pending => true,
            Poll::Ready(result) => {
                failed = failed.take().or(result.err());
                false
            }
        });
        match failed {
            Some(error) => Poll::Ready(Err(error)),
            None if running.is_empty() => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    })
    .await
}

/// Prove the peer with one reply, then hold every request it has queued since.
async fn hold_pipeline<'s>(remote: &Content<'s>, data: &[u8]) -> TestResult<Vec<Asked<'s>>> {
    let first = asked(remote).await?;
    sleep(FIRST_REPLY).await;
    answer(first, data).await?;
    let mut held = Vec::new();
    while held.len() < DEPTH {
        held.push(asked(remote).await?);
    }
    Ok(held)
}

/// Whether a request on `link` gets memory for its reply. It is cancelled at once.
async fn starts(link: &Exchange<'_>, lease: RangeLease) -> TestResult<bool> {
    let mut fetch = Box::pin(link.fetch(lease));
    match poll_fn(|cx| Poll::Ready(fetch.as_mut().poll(cx))).await {
        Poll::Pending => Ok(true),
        Poll::Ready(Err(StreamError::Busy)) => Ok(false),
        Poll::Ready(other) => Err(format!("unexpected reply: {other:?}").into()),
    }
}

/// Whether this process holds no memory for any reply. Needs the smallest download budget, in
/// which the whole file of `net`, with [`LARGE`] groups, only fits alone. `link` is another
/// session than those under test.
async fn memory_is_free(net: &Network, link: &Exchange<'_>, name: &str) -> TestResult<bool> {
    let mut task = net.files.task(name, &net.a.watch, net.binding)?;
    starts(link, task.begin_range(0, u32::try_from(LARGE)?)?).await
}

/// A task that holds the whole file, and the seed that shares it.
async fn stocked<'a>(
    net: &Network,
    name: &str,
    host: &'a network::Host,
) -> TestResult<(DownloadTask<'a>, Arc<PartialSeed<'a>>)> {
    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let index = Arc::new(index);
    let mut task = net.files.task(name, &host.watch, net.binding)?;
    let lease = task.begin_range(0, u32::try_from(GROUPS)?)?;
    let block = net.files.origin(*lease.request(), Duration::ZERO).await?;
    task.commit_origin(&lease, block.revision, &block.data, index.as_ref())?;
    let seed = Arc::new(task.partial_seed(index)?);
    Ok((task, seed))
}

/// How an ended seed fails. Hosts serve in a loop, so the call has to wait for a stream, and
/// the peer has to get an answer to it.
async fn refusal(
    downloader: &Exchange<'_>,
    uploader: &Exchange<'_>,
    seed: &Arc<PartialSeed<'_>>,
    copy: &mut DownloadTask<'_>,
) -> TestResult<StreamError> {
    let mut serving = Box::pin(uploader.serve(Arc::clone(seed)));
    let early = poll_fn(|cx| Poll::Ready(serving.as_mut().poll(cx).is_ready())).await;
    assert!(!early, "an ended seed did not wait for a stream");
    let lease = copy.begin_range(0, 1)?;
    let (served, reply) = timeout(LIMIT, async {
        tokio::join!(serving, downloader.fetch(lease))
    })
    .await?;
    assert!(matches!(
        reply,
        Err(StreamError::RemoteReset(AppErrorCode::Unavailable))
    ));
    Ok(served.err().ok_or("an ended seed served a range")?)
}

/// Let the coordinator open every request it wants, without waiting for a reply.
async fn fill(swarm: &mut Swarm<'_, '_>) -> TestResult {
    let mut turn = std::pin::pin!(swarm.next_peer());
    if poll_fn(|cx| Poll::Ready(turn.as_mut().poll(cx).is_pending())).await {
        Ok(())
    } else {
        Err("a reply was ready".into())
    }
}

/// Commit peer responses until the task is complete or a request fails.
async fn pull(swarm: &mut Swarm<'_, '_>, data: &[u8]) -> TestResult<Option<(PeerId, StreamError)>> {
    let (_, index) = compute_outboard(data)?;
    while let Some(item) = swarm.next_peer().await? {
        if let Progress::Retry { peer, error } = item.commit(&index)? {
            return Ok(Some((peer, error)));
        }
    }
    Ok(None)
}

/// Every remaining byte must come from the origin without another failure report.
async fn finish_from_origin<'s>(
    swarm: &mut Swarm<'s, '_>,
    net: &'s network::Files,
    data: &[u8],
) -> TestResult {
    let (_, index) = compute_outboard(data)?;
    let mut origin = |request| net.origin(request, Duration::ZERO);
    while let Some(item) = swarm.next(&mut origin).await? {
        assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
    }
    let done = swarm.contribution();
    assert_eq!(done.peer_failures, 1);
    assert_eq!(done.direct_bytes, CHUNK_GROUP_SIZE_BYTES);
    assert_eq!(
        done.origin_bytes.saturating_add(done.direct_bytes),
        u64::try_from(data.len())?
    );
    Ok(())
}

#[tokio::test]
async fn one_peer_answers_queued_requests_out_of_order() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let upload = async {
        // Nothing is answered until all four are open, so a coordinator that waits
        // for each reply cannot get past this point.
        let mut held = hold_pipeline(&remote, &data).await?;
        let mut starts: Vec<_> = held
            .iter()
            .map(|(_, request)| request.start_group)
            .collect();
        starts.sort_unstable();
        starts.dedup();
        assert_eq!(starts.len(), DEPTH, "requests of one peer overlap");
        while let Some(last) = held.pop() {
            answer(last, &data).await?;
        }
        for _ in 1 + DEPTH..usize::try_from(GROUPS)? {
            answer(asked(&remote).await?, &data).await?;
        }
        TestResult::Ok(())
    };
    let (failure, ()) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), upload)
    })
    .await??;
    assert!(failure.is_none());
    assert_eq!(
        swarm.contribution().direct_bytes,
        net.binding.content_id.total_bytes
    );
    drop(swarm);
    assert!(!net.files.published("a")?);
    task.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

/// The origin answers only when `DEPTH` requests wait for it, so a coordinator that waits
/// for each reply never gets one.
#[tokio::test]
async fn the_origin_gets_its_next_requests_before_it_answers() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let together = tokio::sync::Barrier::new(DEPTH);
    let open = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let options = Options {
        origin_requests: DEPTH,
        ..options(1, NEVER)
    };
    let mut swarm = Swarm::new(&mut task, options)?;
    let mut origin = |request| {
        let now = open.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        most.fetch_max(now, Ordering::Relaxed);
        let (net, together) = (&net, &together);
        async move {
            together.wait().await;
            net.files.origin(request, Duration::ZERO).await
        }
    };
    timeout(LIMIT, async {
        while let Some(item) = swarm.next(&mut origin).await? {
            open.fetch_sub(1, Ordering::Relaxed);
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
        }
        TestResult::Ok(())
    })
    .await??;
    assert_eq!(most.load(Ordering::Relaxed), DEPTH);
    assert_eq!(
        swarm.contribution().origin_bytes,
        net.binding.content_id.total_bytes
    );
    drop(swarm);
    task.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn the_host_changes_the_origin_requests_of_a_running_swarm() -> TestResult {
    let net = Network::new().await?;
    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let open = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let options = Options {
        origin_requests: 1,
        ..options(1, NEVER)
    };
    let mut swarm = Swarm::new(&mut task, options)?;
    for invalid in [0, usize::MAX] {
        assert!(matches!(
            swarm.set_origin_requests(invalid),
            Err(SwarmError::Options)
        ));
    }
    let mut origin = |request| {
        let now = open.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        most.fetch_max(now, Ordering::Relaxed);
        net.files.origin(request, Duration::from_millis(5))
    };
    let mut commits = 0;
    timeout(LIMIT, async {
        while let Some(item) = swarm.next(&mut origin).await? {
            open.fetch_sub(1, Ordering::Relaxed);
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
            commits += 1;
            if commits == 1 {
                assert_eq!(most.swap(0, Ordering::Relaxed), 1);
                swarm.set_origin_requests(DEPTH)?;
            } else if commits == 2 {
                assert_eq!(most.swap(0, Ordering::Relaxed), DEPTH);
                swarm.set_origin_requests(1)?;
            }
        }
        TestResult::Ok(())
    })
    .await??;
    // Nothing was cancelled, and no request started while another was still open.
    assert_eq!(commits, GROUPS);
    assert_eq!(most.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn a_failed_origin_request_does_not_disturb_the_others() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let asked = AtomicUsize::new(0);
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    let mut origin = |request| {
        let fails = asked.fetch_add(1, Ordering::Relaxed) == 1;
        let net = &net;
        async move {
            if fails {
                return Err(std::io::Error::other("connection reset"));
            }
            net.files.origin(request, Duration::from_millis(20)).await
        }
    };
    let mut failures = 0;
    timeout(LIMIT, async {
        while let Some(item) = swarm.next(&mut origin).await? {
            match item.commit(&index) {
                Ok(progress) => assert!(matches!(progress, Progress::Committed(_))),
                Err(SwarmError::Origin(_)) => failures += 1,
                Err(error) => return Err(error.into()),
            }
        }
        TestResult::Ok(())
    })
    .await??;
    // Eight groups and one repetition: nothing else was cancelled or asked for twice.
    assert_eq!((failures, asked.load(Ordering::Relaxed)), (1, 9));
    drop(swarm);
    task.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

/// Reports the wall time that queued requests save on a path with a fixed delay.
#[tokio::test]
async fn queued_requests_share_an_injected_round_trip() -> TestResult {
    const ROUND_TRIP: Duration = Duration::from_millis(100);
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let mut peak = 0;
    let mut waiting = VecDeque::new();
    let delayed = async {
        loop {
            let due = waiting.front().map(|&(due, _)| due);
            tokio::select! {
                stream = remote.accept_bi() => {
                    waiting.push_back((Instant::now() + ROUND_TRIP, stream?));
                    peak = waiting.len().max(peak);
                }
                () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                    let (_, stream) = waiting.pop_front().ok_or("no request")?;
                    answer(read_request(stream).await?, &data).await?;
                }
            }
        }
    };
    let start = Instant::now();
    let failure = timeout(LIMIT, async {
        tokio::select! {
            result = pull(&mut swarm, &data) => result,
            ended = delayed => ended,
        }
    })
    .await??;
    let elapsed = start.elapsed();
    assert!(failure.is_none());
    eprintln!("{GROUPS} requests, injected delay {ROUND_TRIP:?}: {elapsed:?}, peak {peak}");
    assert!(peak >= DEPTH, "{peak}");
    Ok(())
}

/// Six downloads want more than the budget. A reply counts from its request to its commit.
#[tokio::test]
async fn requested_replies_never_exceed_the_memory_budget() -> TestResult {
    const BUDGET: usize = 5 * 1024 * 1024;
    const TASKS: usize = 6;
    /// One mebibyte, the first request to a peer of an unknown rate.
    const REQUEST: u32 = 64;
    set_download_budget(u64::try_from(BUDGET)?);
    let net = Network::with_file(network::B, LARGE).await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut extra = net.files.task("extra", &net.a.watch, net.binding)?;
    let mut tasks = (0..TASKS)
        .map(|id| net.files.task(&format!("t{id}"), &net.a.watch, net.binding))
        .collect::<TestResult<Vec<_>>>()?;
    let mut swarms = Vec::new();
    for task in &mut tasks {
        let mut swarm = Swarm::new(task, options(REQUEST, NEVER))?;
        swarm.offer(&link, window(0, 0..LARGE))?;
        fill(&mut swarm).await?;
        swarms.push(swarm);
    }

    // The budget is used as far as whole replies fit, and no further.
    let reply = extra.begin_range(0, REQUEST)?;
    let size = reply.request().max_response_bytes()?;
    let open = Cell::new(0_usize);
    let mut first = VecDeque::new();
    while open.get() + size <= BUDGET {
        let one = timeout(LIMIT, asked(&remote)).await??;
        open.set(open.get() + one.1.max_response_bytes()?);
        first.push_back(one);
    }
    assert!(first.len() < TASKS);
    assert!(!starts(&link, reply).await?);

    let most = Cell::new(open.get());
    let replies = async {
        loop {
            let (stream, request) = if let Some(one) = first.pop_front() {
                one
            } else {
                let one = asked(&remote).await?;
                open.set(open.get() + one.1.max_response_bytes()?);
                most.set(most.get().max(open.get()));
                one
            };
            send(stream, &encode_validated_range(&data, &index, &request)?).await?;
        }
    };
    let (held, proof) = (&open, &index);
    let content_id = net.binding.content_id;
    let downloads = swarms
        .iter_mut()
        .map(|swarm| -> Running<'_> {
            Box::pin(async move {
                while let Some(item) = swarm.next_peer().await? {
                    // The commit releases the memory. Nothing else runs until it is counted.
                    let Progress::Committed(done) = item.commit(proof)? else {
                        return Err("a request failed".into());
                    };
                    let request = RangeRequest {
                        content_id,
                        start_group: done.start_group,
                        group_count: done.group_count,
                        omit_proof: false,
                    };
                    held.set(held.get() - request.max_response_bytes()?);
                }
                Ok(())
            })
        })
        .collect();
    timeout(Duration::from_secs(30), async {
        tokio::select! {
            result = join_all(downloads) => result,
            ended = replies => ended,
        }
    })
    .await??;
    assert!(most.get() <= BUDGET, "{} of {BUDGET}", most.get());
    for swarm in &swarms {
        assert_eq!(swarm.contribution().direct_bytes, content_id.total_bytes);
        assert_eq!(swarm.contribution().peer_failures, 0);
    }
    // In the smallest budget, the whole file does not fit beside any reply that kept its memory.
    set_download_budget(0);
    let whole_file = extra.begin_range(0, u32::try_from(LARGE)?)?;
    assert!(starts(&link, whole_file).await?);
    Ok(())
}

#[tokio::test]
async fn stalled_requests_of_one_peer_leave_upload_memory_for_others() -> TestResult {
    /// More streams than the smallest budget has room for.
    const UPLOADS: usize = 100;
    set_upload_budget(0);
    let net = Network::new().await?;
    let other = Network::with_responder([43; 32]).await?;
    let (_task, seed) = stocked(&net, "stock", &net.a).await?;
    let (_other_task, other_seed) = stocked(&other, "stock", &other.a).await?;
    let uploader = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    // The type byte opens the stream. The request never comes.
    let mut stalled = Vec::new();
    for _ in 0..UPLOADS {
        stalled.push(remote.open_bi(StreamKind::Range, &[]).await?);
    }
    let mut uploads: Vec<_> = (0..UPLOADS)
        .map(|_| Box::pin(uploader.serve(Arc::clone(&seed))))
        .collect();
    let mut refused = false;
    let settled = poll_fn(|cx| {
        uploads.retain_mut(|upload| match upload.as_mut().poll(cx) {
            Poll::Ready(result) => {
                refused |= matches!(result, Err(StreamError::Busy));
                false
            }
            Poll::Pending => true,
        });
        if refused {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    // The peer has all that it can get, and keeps it from here on.
    timeout(LIMIT, settled).await?;
    assert!(!uploads.is_empty());

    let downloader = Exchange::new(&other.b.session)?;
    let sender = Exchange::new(&other.a.session)?;
    let mut task = other.files.task("copy", &other.b.watch, other.binding)?;
    let mut transfer = async || -> TestResult {
        let lease = task.begin_range(0, 1)?;
        let (_reply, _served) = timeout(LIMIT, async {
            tokio::try_join!(
                downloader.fetch(lease),
                sender.serve(Arc::clone(&other_seed))
            )
        })
        .await??;
        Ok(())
    };
    // More than the whole budget, so a finished upload that kept its memory would show.
    for _ in 0..=UPLOADS {
        transfer().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_changed_staged_file_is_reported_to_the_host_once() -> TestResult {
    let net = Network::new().await?;
    let (_task, seed) = stocked(&net, "stock", &net.b).await?;
    let downloader = Exchange::new(&net.a.session)?;
    let uploader = Exchange::new(&net.b.session)?;
    let mut copy = net.files.task("copy", &net.a.watch, net.binding)?;
    let part = net.files.0.join("stock.part");
    let mut bytes = std::fs::read(&part)?;
    *bytes.first_mut().ok_or("empty stage")? ^= 1;
    std::fs::write(&part, bytes)?;
    let lease = copy.begin_range(0, 1)?;
    let (reply, served) = timeout(LIMIT, async {
        tokio::join!(downloader.fetch(lease), uploader.serve(Arc::clone(&seed)))
    })
    .await?;
    assert!(matches!(
        served,
        Err(StreamError::Xfer(XferError::LocalDataChanged))
    ));
    assert!(matches!(
        reply,
        Err(StreamError::RemoteReset(AppErrorCode::LocalDataChanged))
    ));
    let again = refusal(&downloader, &uploader, &seed, &mut copy).await?;
    assert!(
        matches!(again, StreamError::Xfer(XferError::LocalDataChanged)),
        "{again:?}"
    );
    let reported = net.audit.changed.lock().map_err(|_| "poisoned")?;
    assert_eq!(*reported, [net.binding.content_id]);
    Ok(())
}

/// A host may go on serving the seed of a download that has just ended, whichever way.
#[tokio::test]
async fn an_ended_seed_refuses_a_stream_before_it_fails() -> TestResult {
    let net = Network::new().await?;
    let downloader = Exchange::new(&net.a.session)?;
    let uploader = Exchange::new(&net.b.session)?;
    let mut copy = net.files.task("copy", &net.a.watch, net.binding)?;

    let (mut complete, seed) = stocked(&net, "complete", &net.b).await?;
    complete.publish()?;
    let error = refusal(&downloader, &uploader, &seed, &mut copy).await?;
    assert!(
        matches!(error, StreamError::Xfer(XferError::Published)),
        "{error:?}"
    );

    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let index = Arc::new(index);
    let mut wrong =
        net.files
            .task_with(RootTrust::Community, "wrong", &net.b.watch, net.binding)?;
    let seed = Arc::new(wrong.partial_seed(Arc::clone(&index))?);
    let lease = wrong.begin_range(0, 1)?;
    let block = net.files.origin(*lease.request(), Duration::ZERO).await?;
    let mut real = block.data.to_vec();
    *real.first_mut().ok_or("empty group")? ^= 1;
    assert!(matches!(
        wrong.commit_origin(&lease, block.revision, &real, index.as_ref()),
        Err(XferError::RootContradicted)
    ));
    let error = refusal(&downloader, &uploader, &seed, &mut copy).await?;
    assert!(
        matches!(error, StreamError::Xfer(XferError::RootContradicted)),
        "{error:?}"
    );
    // Neither error ended the session.
    net.a.session.ticket()?;
    net.b.session.ticket()?;
    Ok(())
}

#[tokio::test]
async fn a_serial_uploader_serves_a_pipeline_without_failures() -> TestResult {
    set_download_budget(0);
    let net = Network::new().await?;
    let probe = Network::with_file([43; 32], LARGE).await?;
    let data = net.files.read("origin")?;
    let (id, index) = compute_outboard(&data)?;
    let index = Arc::new(index);
    let mut b = net.files.task("b", &net.b.watch, net.binding)?;
    let lease = b.begin_range(0, u32::try_from(GROUPS)?)?;
    let block = net.files.origin(*lease.request(), Duration::ZERO).await?;
    b.commit_origin(&lease, block.revision, &block.data, index.as_ref())?;
    let seed = Arc::new(b.partial_seed(Arc::clone(&index))?);
    let link = Exchange::new(&net.a.session)?;
    let uploader = Exchange::new(&net.b.session)?;
    let probing = Exchange::new(&probe.a.session)?;
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut a, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let (first, _) = timeout(LIMIT, async {
        tokio::try_join!(async { TestResult::Ok(swarm.next_peer().await?) }, async {
            Ok(uploader.serve(Arc::clone(&seed)).await?)
        })
    })
    .await??;
    let progress = first.ok_or("no response")?.commit(index.as_ref())?;
    assert!(matches!(progress, Progress::Committed(_)));
    fill(&mut swarm).await?;
    assert!(!memory_is_free(&probe, &probing, "queued").await?);
    let upload = async {
        for _ in 1..GROUPS {
            uploader.serve(Arc::clone(&seed)).await?;
        }
        TestResult::Ok(())
    };
    let (failure, ()) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), upload)
    })
    .await??;
    assert!(failure.is_none());
    assert_eq!(swarm.contribution().direct_bytes, id.total_bytes);
    assert_eq!(swarm.contribution().peer_failures, 0);
    assert!(memory_is_free(&probe, &probing, "committed").await?);
    drop(swarm);
    let (received, sent) = (link.finish(None), uploader.finish(None));
    assert_eq!(received.ticket_id, net.ticket.payload.ticket_id);
    assert_eq!(received.verified_bytes, id.total_bytes);
    assert_eq!(sent.sent_bytes, id.total_bytes);
    a.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn refused_queued_requests_shrink_the_pipeline_without_a_failure() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    // A single window: a refusal that dropped the hint would end the transfer here.
    swarm.offer(&link, whole(0))?;
    let upload = async {
        let mut held = hold_pipeline(&remote, &data).await?;
        for (mut stream, _) in held.drain(1..) {
            stream.reset(AppErrorCode::Unavailable)?;
        }
        answer(held.pop().ok_or("no request")?, &data).await?;
        loop {
            let one = asked(&remote).await?;
            // The peer has memory for one upload. It has to be enough from now on.
            let second = poll_fn(|cx| {
                let extra = std::pin::pin!(remote.accept_bi());
                Poll::Ready(extra.poll(cx).is_ready())
            });
            assert!(!second.await, "asked for more than the peer accepts");
            answer(one, &data).await?;
        }
    };
    let mut refusals = 0;
    let download = async {
        while let Some((_, error)) = pull(&mut swarm, &data).await? {
            assert!(matches!(
                error,
                StreamError::RemoteReset(AppErrorCode::Unavailable)
            ));
            refusals += 1;
        }
        TestResult::Ok(())
    };
    timeout(LIMIT, async {
        tokio::select! {
            result = download => result,
            ended = upload => ended,
        }
    })
    .await??;
    assert_eq!(refusals, DEPTH - 1);
    assert_eq!(swarm.contribution().peer_failures, 0);
    assert_eq!(
        swarm.contribution().direct_bytes,
        net.binding.content_id.total_bytes
    );
    Ok(())
}

/// The refusals arrive at once, but the host is still writing and cannot see them.
#[tokio::test]
async fn a_slow_local_write_does_not_turn_refusals_into_a_failure() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let writing = Notify::new();
    let upload = async {
        let mut held = hold_pipeline(&remote, &data).await?;
        let queued = held.split_off(1);
        answer(held.pop().ok_or("no request")?, &data).await?;
        writing.notified().await;
        for (mut stream, _) in queued {
            stream.reset(AppErrorCode::Unavailable)?;
        }
        loop {
            answer(asked(&remote).await?, &data).await?;
        }
    };
    let mut refusals = 0;
    let download = async {
        let mut replies = 0;
        while let Some(item) = swarm.next_peer().await? {
            replies += 1;
            if replies == 2 {
                writing.notify_one();
                sleep(Duration::from_millis(2500)).await;
            }
            if let Progress::Retry { .. } = item.commit(&index)? {
                refusals += 1;
            }
        }
        TestResult::Ok(())
    };
    timeout(LIMIT, async {
        tokio::select! {
            result = download => result,
            ended = upload => ended,
        }
    })
    .await??;
    assert_eq!(refusals, DEPTH - 1);
    assert_eq!(swarm.contribution().peer_failures, 0);
    Ok(())
}

/// A peer that uploads in turn was busy with the request it lost to another peer.
#[tokio::test]
async fn a_refusal_right_after_a_lost_race_is_not_a_failure() -> TestResult {
    let net = Network::new().await?;
    let rival = Network::with_responder([43; 32]).await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let other = Exchange::new(&rival.a.session)?;
    let remote = net.b.session.content()?;
    let other_remote = rival.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(2, Duration::from_millis(20)))?;
    swarm.offer(&link, whole(0))?;
    // Two groups each: one reply proves the peer, three more requests claim the rest.
    let holding = async {
        answer(asked(&remote).await?, &data).await?;
        let mut held = Vec::new();
        while held.len() < 3 {
            held.push(asked(&remote).await?);
        }
        TestResult::Ok(held)
    };
    let mut held = timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the peer did not stall".into()),
            held = holding => held,
        }
    })
    .await??;
    let queued = held.split_off(1);
    let contested = held.pop().ok_or("no request")?;
    let first = contested.1.start_group;
    swarm.offer(
        &other,
        Availability {
            sequence: 0,
            ranges: std::iter::once(first..first.saturating_add(2)).collect(),
        },
    )?;
    let upload = async {
        let raced = asked(&other_remote).await?;
        assert_eq!(raced.1, contested.1);
        sleep(Duration::from_millis(2500)).await;
        answer(raced, &data).await?;
        sleep(Duration::from_millis(100)).await;
        for (mut stream, _) in queued {
            stream.reset(AppErrorCode::Unavailable)?;
        }
        loop {
            answer(asked(&remote).await?, &data).await?;
        }
    };
    let mut refusals = 0;
    let download = async {
        while pull(&mut swarm, &data).await?.is_some() {
            refusals += 1;
        }
        TestResult::Ok(())
    };
    timeout(LIMIT, async {
        tokio::select! {
            result = download => result,
            ended = upload => ended,
        }
    })
    .await??;
    assert_eq!(refusals, 2);
    let done = swarm.contribution();
    assert_eq!((done.cancelled_hedges, done.peer_failures), (1, 0));
    Ok(())
}

#[tokio::test]
async fn refusals_after_a_long_hold_are_one_failure() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let upload = async {
        let held = hold_pipeline(&remote, &data).await?;
        // Much longer than a peer without upload memory needs to say so.
        sleep(Duration::from_millis(2500)).await;
        for (mut stream, _) in held {
            stream.reset(AppErrorCode::Unavailable)?;
        }
        TestResult::Ok(())
    };
    let (failure, ()) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), upload)
    })
    .await??;
    let (peer, error) = failure.ok_or("the refusal was not reported")?;
    assert_eq!(peer, link.remote());
    assert!(matches!(
        error,
        StreamError::RemoteReset(AppErrorCode::Unavailable)
    ));
    // Neither the other three requests nor the stale hint survive.
    assert!(matches!(swarm.next_peer().await, Err(SwarmError::NoSource)));
    timeout(LIMIT, finish_from_origin(&mut swarm, &net.files, &data)).await?
}

/// The community evidence is wrong in two groups. The peer delivers one of them before the
/// origin contradicts the other, and the file must be the origin's in both.
#[tokio::test]
async fn a_wrong_community_root_ends_in_the_origin_file() -> TestResult {
    /// Groups that the peer delivers first.
    const HELD: u64 = 4;
    let net = Network::new().await?;
    let named = net.files.read("origin")?;
    let (_, index) = compute_outboard(&named)?;
    let mut real = named.clone();
    let groups = real.chunks_mut(usize::try_from(CHUNK_GROUP_SIZE_BYTES)?);
    for (_, group) in groups.enumerate().filter(|(at, _)| matches!(at, 1 | 6)) {
        *group.first_mut().ok_or("empty group")? ^= 1;
    }
    std::fs::write(net.files.0.join("origin"), &real)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net
        .files
        .task_with(RootTrust::Community, "a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, window(0, 0..HELD))?;
    let upload = async {
        for _ in 0..HELD {
            answer(asked(&remote).await?, &named).await?;
        }
        TestResult::Ok(())
    };
    let commits = async {
        for _ in 0..HELD {
            let item = swarm.next_peer().await?.ok_or("nothing to commit")?;
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
        }
        TestResult::Ok(())
    };
    timeout(LIMIT, async { tokio::try_join!(upload, commits) }).await??;
    let mut contradictions = 0;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    while let Some(item) = timeout(LIMIT, swarm.next(&mut origin)).await?? {
        match item.commit(&index)? {
            Progress::Committed(_) => {}
            Progress::RootContradicted => contradictions += 1,
            Progress::Retry { error, .. } => return Err(error.into()),
        }
    }
    assert_eq!(contradictions, 1);
    // Every byte of the file now counts as the origin's, and the peer did nothing wrong.
    let done = swarm.contribution();
    assert_eq!((done.direct_bytes, done.peer_failures), (0, 0));
    assert_eq!(done.origin_bytes, net.binding.content_id.total_bytes);
    assert!(net.audit.bad_proofs.lock().map_err(|_| "audit")?.is_empty());
    assert_eq!(swarm.peer_limit(), 0);
    assert!(matches!(
        swarm.offer(&link, whole(1)),
        Err(SwarmError::Offer)
    ));
    drop(swarm);
    task.publish()?;
    assert!(net.files.read("a")? == real);
    Ok(())
}

/// Datagrams are hints. One that is old or cannot be read says nothing about the next one,
/// however many of them arrive.
#[tokio::test]
async fn stale_and_unreadable_windows_do_not_end_the_listener() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.follow(&link)?;
    let upload = async {
        remote.send_datagram(window(7, 0..1).encode(net.binding)?)?;
        answer(asked(&remote).await?, &data).await?;
        // Only this one offers group 1, so a request for it would prove that it counted.
        remote.send_datagram(window(6, 1..2).encode(net.binding)?)?;
        let other = ContentBinding {
            mapping_id: [42; 16],
            ..net.binding
        };
        let foreign = window(9, 1..2).encode(other)?;
        let short = window(9, 1..2).encode(net.binding)?.split_off(1);
        // More than one call of the listener skips.
        for _ in 0..20 {
            remote.send_datagram(foreign.clone())?;
            remote.send_datagram(short.clone())?;
        }
        remote.send_datagram(window(8, 2..GROUPS).encode(net.binding)?)?;
        let mut starts = Vec::new();
        for _ in 2..GROUPS {
            let request = asked(&remote).await?;
            starts.push(request.1.start_group);
            answer(request, &data).await?;
        }
        TestResult::Ok(starts)
    };
    let commits = async {
        for _ in 1..GROUPS {
            let item = swarm.next_peer().await?.ok_or("nothing to commit")?;
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
        }
        TestResult::Ok(())
    };
    let (mut starts, ()) = timeout(LIMIT, async { tokio::try_join!(upload, commits) }).await??;
    starts.sort_unstable();
    assert!(starts.into_iter().eq(2..GROUPS));
    Ok(())
}

/// Nobody is at fault when a peer does not implement range streams. The task goes on without
/// it, and the session stays open for whatever else the peer supports.
#[tokio::test]
async fn an_unsupported_source_is_dropped_without_a_failure() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let refusal = async {
        let (mut stream, _) = asked(&remote).await?;
        stream.reset(AppErrorCode::Unsupported)?;
        TestResult::Ok(())
    };
    let (failure, ()) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), refusal)
    })
    .await??;
    let (peer, error) = failure.ok_or("the refusal was not reported")?;
    assert_eq!(peer, link.remote());
    assert!(matches!(
        error,
        StreamError::RemoteReset(AppErrorCode::Unsupported)
    ));
    // Its stale hint is gone, and a fresh one does not bring it back.
    assert!(matches!(swarm.next_peer().await, Err(SwarmError::NoSource)));
    assert!(matches!(
        swarm.offer(&link, whole(1)),
        Err(SwarmError::Offer)
    ));
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    while let Some(item) = timeout(LIMIT, swarm.next(&mut origin)).await?? {
        assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
    }
    let done = swarm.contribution();
    assert_eq!((done.direct_bytes, done.peer_failures), (0, 0));
    assert_eq!(done.origin_bytes, net.binding.content_id.total_bytes);
    assert!(net.audit.bad_proofs.lock().map_err(|_| "audit")?.is_empty());
    net.a.session.ticket()?;
    net.b.session.ticket()?;
    Ok(())
}

/// The expected completion time counts what the peer delivered since a request was
/// opened. Counting earlier bytes as well would delay the race for the last range.
#[tokio::test]
async fn a_stalled_last_request_is_late_after_its_own_queue() -> TestResult {
    const SERVICE: Duration = Duration::from_millis(200);
    let net = Network::new().await?;
    let other = Network::with_responder([43; 32]).await?;
    let data = net.files.read("origin")?;
    let holder = Exchange::new(&net.a.session)?;
    let spare = Exchange::new(&other.a.session)?;
    let remote = net.b.session.content()?;
    let spare_remote = other.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, Duration::from_millis(20)))?;
    swarm.offer(&holder, whole(0))?;
    let (_, index) = compute_outboard(&data)?;
    let start = Instant::now();
    let served = async {
        for _ in 1..GROUPS {
            let one = asked(&remote).await?;
            sleep(SERVICE).await;
            answer(one, &data).await?;
        }
        asked(&remote).await
    };
    let commits = async {
        for _ in 1..GROUPS {
            let item = swarm.next_peer().await?.ok_or("nothing to commit")?;
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
        }
        fill(&mut swarm).await
    };
    let (held, ()) = timeout(LIMIT, async { tokio::try_join!(served, commits) }).await??;
    let service = start.elapsed() / u32::try_from(GROUPS - 1)?;
    // The holder needs one more service time. Without a rate, the other peer waits for
    // that to pass. Counting all seven earlier groups would take five times as long.
    swarm.offer(&spare, whole(0))?;
    let stalled = Instant::now();
    let raced = timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the race ended early".into()),
            raced = asked(&spare_remote) => raced,
        }
    })
    .await??;
    let waited = stalled.elapsed();
    assert_eq!(held.1, raced.1);
    assert!(waited < service * 3, "{waited:?}, service {service:?}");
    Ok(())
}

#[tokio::test]
async fn a_lost_session_ends_its_whole_pipeline_as_one_failure() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let departing = async {
        let remote = net.b.session.content()?;
        let held = hold_pipeline(&remote, &data).await?;
        drop((held, remote));
        drop(net.b);
        TestResult::Ok(())
    };
    // Dropping the held streams resets them first. Those refusals may be reported,
    // but only the lost session is a failure.
    let download = async {
        while let Some((_, error)) = pull(&mut swarm, &data).await? {
            if !matches!(error, StreamError::RemoteReset(AppErrorCode::Unavailable)) {
                return TestResult::Ok(());
            }
        }
        Err("the lost session was not reported".into())
    };
    timeout(LIMIT, async { tokio::try_join!(download, departing) }).await??;
    timeout(LIMIT, finish_from_origin(&mut swarm, &net.files, &data)).await??;
    drop(swarm);
    task.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn a_bad_proof_ends_the_whole_pipeline_and_is_reported_once() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let corrupt = async {
        let mut held = hold_pipeline(&remote, &data).await?;
        let (mut stream, request) = held.pop().ok_or("no request")?;
        let (_, index) = compute_outboard(&data)?;
        let mut reply = encode_validated_range(&data, &index, &request)?.to_vec();
        *reply.last_mut().ok_or("empty reply")? ^= 1;
        stream.write_all(&reply).await?;
        stream.finish()?;
        TestResult::Ok(held)
    };
    let (failure, held) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), corrupt)
    })
    .await??;
    let (peer, error) = failure.ok_or("the bad proof was not reported")?;
    assert_eq!(peer, link.remote());
    assert!(error.should_penalize_peer());
    assert!(matches!(
        swarm.offer(&link, whole(1)),
        Err(SwarmError::Offer)
    ));
    timeout(LIMIT, finish_from_origin(&mut swarm, &net.files, &data)).await??;
    assert_eq!(held.len(), DEPTH - 1);
    assert_eq!(
        net.audit.bad_proofs.lock().map_err(|_| "audit")?.as_slice(),
        &[link.remote()]
    );
    Ok(())
}

#[tokio::test]
async fn a_revocation_stops_every_queued_request() -> TestResult {
    set_download_budget(0);
    let net = Network::new().await?;
    let probe = Network::with_file([43; 32], LARGE).await?;
    let data = net.files.read("origin")?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let probing = Exchange::new(&probe.a.session)?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(1, NEVER))?;
    swarm.offer(&link, whole(0))?;
    let held = timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the download ended early".into()),
            held = hold_pipeline(&remote, &data) => held,
        }
    })
    .await??;
    assert!(!memory_is_free(&probe, &probing, "before").await?);
    net.set_script_rule(2, true)?;
    assert!(matches!(
        timeout(LIMIT, swarm.next_peer()).await?,
        Err(SwarmError::Task(XferError::ContentRevoked))
    ));
    // The coordinator still exists, but none of its requests does.
    assert!(memory_is_free(&probe, &probing, "after").await?);
    assert_eq!(swarm.contribution().direct_bytes, CHUNK_GROUP_SIZE_BYTES);
    assert!(net.b.session.ticket().is_err());
    drop(held);
    Ok(())
}

#[tokio::test]
async fn a_resetting_peer_yields_the_range_to_a_healthy_one() -> TestResult {
    let mut seeds = [[17_u8; 32], [43; 32]];
    // Equal sources go in identity order, so the resetting peer would always win.
    let mut order = Vec::new();
    for seed in seeds {
        order.push((Identity::from_seed(seed)?.peer_id(), seed));
    }
    order.sort_unstable();
    for (slot, (_, seed)) in seeds.iter_mut().zip(order) {
        *slot = seed;
    }
    let [low, high] = seeds;
    let flaky = Network::with_responder(low).await?;
    let healthy = Network::with_responder(high).await?;
    let data = healthy.files.read("origin")?;
    let bad = Exchange::new(&flaky.a.session)?;
    let good = Exchange::new(&healthy.a.session)?;
    let refusing = flaky.b.session.content()?;
    let serving = healthy.b.session.content()?;
    assert!(bad.remote() < good.remote());
    let mut task = healthy.files.task("a", &healthy.a.watch, healthy.binding)?;
    let mut swarm = Swarm::new(&mut task, options(8, NEVER))?;
    swarm.offer(&bad, whole(0))?;
    swarm.offer(&good, whole(0))?;
    let resets = async {
        loop {
            let (mut stream, _) = asked(&refusing).await?;
            stream.reset(AppErrorCode::Unavailable)?;
        }
    };
    let replies = async {
        loop {
            answer(asked(&serving).await?, &data).await?;
        }
    };
    let download = async {
        let mut sequence = 0;
        while let Some((peer, _)) = pull(&mut swarm, &data).await? {
            assert_eq!(peer, bad.remote());
            // It advertises again at once, before the range is reassigned.
            sequence += 1;
            swarm.offer(&bad, whole(sequence))?;
        }
        TestResult::Ok(sequence)
    };
    let resets = timeout(LIMIT, async {
        tokio::select! {
            result = download => result,
            ended = resets => ended,
            ended = replies => ended,
        }
    })
    .await??;
    assert_eq!(resets, 1);
    assert_eq!(swarm.contribution().peer_failures, 1);
    drop(swarm);
    assert_eq!(
        good.finish(None).verified_bytes,
        healthy.binding.content_id.total_bytes
    );
    assert_eq!(bad.finish(None).verified_bytes, 0);
    Ok(())
}

#[tokio::test]
async fn touching_window_pieces_can_race_the_last_origin_range() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (id, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let started = Notify::new();
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(&mut task, options(8, NEVER))?;
    let mut origin = |_| {
        started.notify_one();
        std::future::pending()
    };
    timeout(LIMIT, async {
        tokio::select! {
            _ = swarm.next(&mut origin) => Err("a stalled origin answered"),
            () = started.notified() => Ok(()),
        }
    })
    .await??;
    // The origin holds all eight groups. Neither piece covers them alone.
    swarm.offer(
        &link,
        Availability {
            sequence: 0,
            ranges: vec![0..4, 4..GROUPS],
        },
    )?;
    let upload = async {
        let one = asked(&remote).await?;
        assert_eq!(one.1.byte_range()?, 0..id.total_bytes);
        answer(one, &data).await
    };
    let commit = async {
        let item = swarm.next(&mut origin).await?.ok_or("nothing to commit")?;
        TestResult::Ok(item.commit(&index)?)
    };
    let (progress, ()) = timeout(LIMIT, async { tokio::try_join!(commit, upload) }).await??;
    assert!(matches!(progress, Progress::Committed(_)));
    let done = swarm.contribution();
    assert_eq!((done.origin_bytes, done.direct_bytes), (0, id.total_bytes));
    assert_eq!(done.cancelled_hedges, 1);
    Ok(())
}

/// Two peers race for the only range. `challenger_wins` selects who answers.
async fn race(challenger_wins: bool) -> TestResult {
    let holder = Network::new().await?;
    let challenger = Network::with_responder([43; 32]).await?;
    let spare = Network::with_responder([47; 32]).await?;
    let data = holder.files.read("origin")?;
    let total = holder.binding.content_id.total_bytes;
    let first = Exchange::new(&holder.a.session)?;
    let second = Exchange::new(&challenger.a.session)?;
    let third = Exchange::new(&spare.a.session)?;
    let holding = holder.b.session.content()?;
    let challenging = challenger.b.session.content()?;
    let idle = spare.b.session.content()?;
    let mut task = holder.files.task("a", &holder.a.watch, holder.binding)?;
    let mut swarm = Swarm::new(&mut task, options(8, Duration::from_millis(20)))?;
    swarm.offer(&first, whole(0))?;
    let held = timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the holder did not stall".into()),
            held = asked(&holding) => held,
        }
    })
    .await??;
    swarm.offer(&second, whole(0))?;
    let raced = timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the race ended early".into()),
            raced = asked(&challenging) => raced,
        }
    })
    .await??;
    assert_eq!(held.1, raced.1);
    // Two copies are the limit, even with another idle peer and time to spare.
    swarm.offer(&third, whole(0))?;
    timeout(LIMIT, async {
        tokio::select! {
            _ = pull(&mut swarm, &data) => Err("the race ended early"),
            _ = asked(&idle) => Err("a third copy was requested"),
            () = sleep(Duration::from_millis(200)) => Ok(()),
        }
    })
    .await??;
    let (winner, loser) = if challenger_wins {
        (raced, held)
    } else {
        (held, raced)
    };
    let (failure, ()) = timeout(LIMIT, async {
        tokio::try_join!(pull(&mut swarm, &data), answer(winner, &data))
    })
    .await??;
    assert!(failure.is_none());
    let done = swarm.contribution();
    assert_eq!((done.direct_bytes, done.origin_bytes), (total, 0));
    assert_eq!((done.cancelled_hedges, done.peer_failures), (1, 0));
    // The loser's reply is no longer wanted, whether or not QUIC still accepts it.
    let _late = answer(loser, &data).await;
    assert!(swarm.next_peer().await?.is_none());
    drop(swarm);
    let credited = (
        first.finish(None).verified_bytes,
        second.finish(None).verified_bytes,
    );
    assert_eq!(
        credited,
        if challenger_wins {
            (0, total)
        } else {
            (total, 0)
        }
    );
    task.publish()?;
    assert_eq!(holder.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn an_idle_peer_overtakes_a_stalled_one() -> TestResult {
    race(true).await
}

#[tokio::test]
async fn a_late_challenger_loses_without_blame() -> TestResult {
    race(false).await
}

#[tokio::test]
async fn forty_peers_all_contribute_when_the_target_needs_them() -> TestResult {
    const PEERS: u8 = 40;
    let mut nets = Vec::new();
    for seed in 100..100 + PEERS {
        nets.push(Network::with_file([seed; 32], LARGE).await?);
    }
    let links = nets
        .iter()
        .map(|net| Exchange::new(&net.a.session))
        .collect::<Result<Vec<_>, _>>()?;
    let remotes = nets
        .iter()
        .map(|net| net.b.session.content())
        .collect::<Result<Vec<_>, _>>()?;
    let net = nets.first().ok_or("no network")?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let mut task = net.files.task("a", &net.a.watch, net.binding)?;
    let mut swarm = Swarm::new(
        &mut task,
        Options {
            downlink_target: Some(NonZeroU64::MAX),
            ..options(1, NEVER)
        },
    )?;

    // No peer sends a second reply before every peer has sent one. The download only ends if
    // the task goes on accepting peers until it has all of them.
    let together = tokio::sync::Barrier::new(usize::from(PEERS));
    let (together, bytes, proof) = (&together, data.as_slice(), &index);
    let uploads = remotes
        .iter()
        .map(|remote| -> Running<'_> {
            Box::pin(async move {
                let (stream, request) = asked(remote).await?;
                sleep(FIRST_REPLY).await;
                send(stream, &encode_validated_range(bytes, proof, &request)?).await?;
                together.wait().await;
                loop {
                    let (stream, request) = asked(remote).await?;
                    send(stream, &encode_validated_range(bytes, proof, &request)?).await?;
                }
            })
        })
        .collect();
    let download = async {
        let mut connected = 0;
        for sequence in 0.. {
            // A host connects to as many peers as the task accepts, and they announce again.
            connected = swarm.peer_limit().min(links.len()).max(connected);
            for link in links.iter().take(connected) {
                swarm.offer(link, window(sequence, 0..LARGE))?;
            }
            let Some(item) = swarm.next_peer().await? else {
                break;
            };
            assert!(matches!(item.commit(&index)?, Progress::Committed(_)));
        }
        TestResult::Ok(())
    };
    timeout(Duration::from_secs(30), async {
        tokio::select! {
            result = download => result,
            ended = join_all(uploads) => ended,
        }
    })
    .await??;
    for (at, link) in links.iter().enumerate() {
        assert!(link.totals().verified_bytes > 0, "peer {at} did nothing");
    }
    let done = swarm.contribution();
    assert_eq!(done.direct_bytes, net.binding.content_id.total_bytes);
    assert_eq!(done.peer_failures, 0);
    Ok(())
}

#[tokio::test]
async fn a_task_accepts_no_more_peers_than_it_needs() -> TestResult {
    let mut nets = Vec::new();
    for seed in 60..69 {
        nets.push(Network::with_responder([seed; 32]).await?);
    }
    let links = nets
        .iter()
        .map(|net| Exchange::new(&net.a.session))
        .collect::<Result<Vec<_>, _>>()?;
    let net = nets.first().ok_or("no network")?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    for (name, downlink_target) in [("limited", Some(NonZeroU64::MIN)), ("open", None)] {
        let mut task = net.files.task(name, &net.a.watch, net.binding)?;
        let mut swarm = Swarm::new(
            &mut task,
            Options {
                downlink_target,
                ..options(1, NEVER)
            },
        )?;
        let limit = swarm.peer_limit();
        let (accepted, others) = links.split_at_checked(limit).ok_or("too few peers")?;
        let extra = others.first().ok_or("too few peers")?;
        for link in accepted {
            swarm.offer(link, whole(0))?;
        }
        assert!(matches!(
            swarm.offer(extra, whole(0)),
            Err(SwarmError::Offer)
        ));
        assert!(matches!(swarm.follow(extra), Err(SwarmError::Offer)));
        // A peer that the task already has may still refresh its offer.
        let [first, _, third, ..] = accepted else {
            return Err("too few peers".into());
        };
        swarm.offer(first, whole(1))?;
        swarm.disconnect(first.remote());
        swarm.offer(extra, whole(0))?;
        assert!(matches!(
            swarm.offer(first, whole(2)),
            Err(SwarmError::Offer)
        ));
        if downlink_target.is_none() {
            continue;
        }
        // The first sample shows that one peer reaches the target. A lost one needs no
        // replacement then.
        let second = nets.get(1).ok_or("no second network")?;
        let remote = second.b.session.content()?;
        fill(&mut swarm).await?;
        answer(timeout(LIMIT, asked(&remote)).await??, &data).await?;
        let item = timeout(LIMIT, swarm.next_peer()).await??;
        let progress = item.ok_or("no response")?.commit(&index)?;
        assert!(matches!(progress, Progress::Committed(_)));
        assert!(swarm.peer_limit() < limit);
        swarm.disconnect(third.remote());
        assert!(matches!(
            swarm.offer(first, whole(2)),
            Err(SwarmError::Offer)
        ));
    }
    Ok(())
}

/// Four tasks queue more than the budget holds. A task that joins later still starts,
/// first from the memory that queued requests leave free, and once that is taken,
/// from the next queued request that ends.
#[tokio::test]
async fn queued_requests_cannot_starve_another_task() -> TestResult {
    const OWNERS: usize = 4;
    /// Fifteen replies of this size fit into the smallest budget.
    const REQUEST: u32 = 16;
    set_download_budget(0);
    let net = Network::with_file(network::B, LARGE).await?;
    let probe = Network::with_file([43; 32], LARGE).await?;
    let data = net.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let probing = Exchange::new(&probe.a.session)?;
    let mut tasks = Vec::new();
    for id in 0..OWNERS {
        tasks.push(
            net.files
                .task(&format!("t{id}"), &net.a.watch, net.binding)?,
        );
    }
    let mut swarms = Vec::new();
    for task in &mut tasks {
        let mut swarm = Swarm::new(task, options(REQUEST, NEVER))?;
        swarm.offer(&link, window(0, 0..LARGE))?;
        fill(&mut swarm).await?;
        swarms.push(swarm);
    }
    // Each task proves the rate while the others hold their first request.
    let mut first = VecDeque::new();
    while first.len() < OWNERS {
        first.push_back(timeout(LIMIT, asked(&remote)).await??);
    }
    for swarm in &mut swarms {
        answer(first.pop_front().ok_or("no request")?, &data).await?;
        let item = timeout(LIMIT, swarm.next_peer()).await??;
        let progress = item.ok_or("no response")?.commit(&index)?;
        assert!(matches!(progress, Progress::Committed(_)));
        fill(swarm).await?;
    }
    let mut spare = probe.files.task("spare", &probe.a.watch, probe.binding)?;
    assert!(starts(&probing, spare.begin_range(0, REQUEST)?).await?);

    // Other tasks take the remaining memory. The joining task has to wait.
    let mut others = (0..16)
        .map(|id| {
            let name = format!("o{id}");
            probe.files.task(&name, &probe.a.watch, probe.binding)
        })
        .collect::<TestResult<Vec<_>>>()?;
    let mut started = Vec::new();
    for other in &mut others {
        if !starts(&probing, spare.begin_range(0, REQUEST)?).await? {
            break;
        }
        let mut swarm = Swarm::new(other, options(REQUEST, NEVER))?;
        swarm.offer(&probing, window(0, 0..LARGE))?;
        fill(&mut swarm).await?;
        started.push(swarm);
    }
    assert!(!starts(&probing, spare.begin_range(0, REQUEST)?).await?);
    let mut task = net.files.task("late", &net.a.watch, net.binding)?;
    let mut joining = Swarm::new(&mut task, options(REQUEST, NEVER))?;
    joining.offer(&link, window(0, 0..LARGE))?;
    fill(&mut joining).await?;

    // One request of a full pipeline ends. Its owner has every chance to refill first.
    let owner = swarms.first_mut().ok_or("no task")?;
    let one = timeout(LIMIT, asked(&remote)).await??;
    answer(one, &data).await?;
    let item = timeout(LIMIT, owner.next_peer()).await??;
    let progress = item.ok_or("no response")?.commit(&index)?;
    assert!(matches!(progress, Progress::Committed(_)));
    fill(owner).await?;
    let replies = async {
        loop {
            answer(asked(&remote).await?, &data).await?;
        }
    };
    let failure = timeout(LIMIT, async {
        tokio::select! {
            result = pull(&mut joining, &data) => result,
            ended = replies => ended,
        }
    })
    .await??;
    assert!(failure.is_none());
    assert_eq!(
        joining.contribution().direct_bytes,
        net.binding.content_id.total_bytes
    );
    Ok(())
}
