//! End-to-end community acceleration without a relay. Both directions use the
//! real network transport, on-disk staging, signed policy and Bao proofs.

#[path = "cooperative/network.rs"]
mod network;

use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use fluxlink_path::ConnectionPath;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::admission::{ReceiptEvidence, SignedReceipt};
use fluxlink_proto::registry::StreamKind;
use fluxlink_xfer::availability::Availability;
use fluxlink_xfer::stream::{StreamError, set_download_budget};
use fluxlink_xfer::swarm::{Exchange, Options, Progress, Swarm, SwarmError};
use fluxlink_xfer::{CHUNK_GROUP_SIZE_BYTES, XferError, compute_outboard};
use network::{A, B, Network};
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);
const HALF: u64 = 4 * CHUNK_GROUP_SIZE_BYTES;
const SERVICE: Duration = Duration::from_millis(100);

fn options(slot: u16) -> Options {
    Options {
        slot,
        participants: 2,
        groups_per_request: 4,
        hedge_after: Duration::from_secs(2),
        ..Options::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_incomplete_peers_accelerate_and_publish_without_relay() -> TestResult {
    let net = Network::new().await?;
    // Only the publisher sees the entire file when constructing the proof index.
    // Each downloader starts from the reviewed root and the delivered proof nodes.
    let id = net.binding.content_id;
    let index = Arc::new(fluxlink_xfer::import_outboard(
        id,
        net.files.read("index")?,
    )?);
    assert_eq!(net.a.session.route()?, ConnectionPath::Direct);
    assert_eq!(net.b.session.route()?, ConnectionPath::Direct);
    let mut origin = |request| net.files.origin(request, SERVICE);
    let mut baseline = net.files.task("baseline", &net.a.watch, net.binding)?;
    let reference = Instant::now();
    let mut solo = Swarm::new(&mut baseline, options(0))?;
    while let Some(item) = solo.next(&mut origin).await? {
        assert!(matches!(
            item.commit(index.as_ref())?,
            Progress::Committed(_)
        ));
    }
    assert_eq!(solo.contribution().origin_bytes, id.total_bytes);
    drop(solo);
    baseline.publish()?;
    let solo_time = reference.elapsed();
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let mut b = net.files.task("b", &net.b.watch, net.binding)?;
    let index_b = Arc::new(fluxlink_xfer::import_outboard(
        id,
        net.files.read("index")?,
    )?);
    let seed_a = Arc::new(a.partial_seed(Arc::clone(&index))?);
    let seed_b = Arc::new(b.partial_seed(Arc::clone(&index_b))?);
    let link_a = Exchange::new(&net.a.session)?;
    let link_b = Exchange::new(&net.b.session)?;
    let start = Instant::now();
    let mut sa = Swarm::new(&mut a, options(0))?;
    let mut sb = Swarm::new(&mut b, options(1))?;
    let mut other_origin = |request| net.files.origin(request, SERVICE);
    let (ra, rb) = tokio::try_join!(sa.next(&mut origin), sb.next(&mut other_origin))?;
    let ca = ra
        .ok_or("A did not schedule origin")?
        .commit(index.as_ref())?;
    let cb = rb
        .ok_or("B did not schedule origin")?
        .commit(index_b.as_ref())?;
    assert!(matches!(ca, Progress::Committed(c) if c.start_group == 0 && c.group_count == 4));
    assert!(matches!(cb, Progress::Committed(c) if c.start_group == 4 && c.group_count == 4));
    assert!(!net.files.published("a")? && !net.files.published("b")?);
    sa.follow(&link_a)?;
    sb.follow(&link_b)?;
    link_a.announce(&seed_a, 1)?;
    link_b.announce(&seed_b, 1)?;
    // next_peer() waits for the announced window however late its datagram arrives,
    // so the origin cannot claim the other half first.
    let downloads = async {
        tokio::try_join!(
            async {
                let item = sa.next_peer().await?.ok_or("A skipped its peer")?;
                assert!(matches!(
                    item.commit(index.as_ref())?,
                    Progress::Committed(_)
                ));
                while let Some(item) = sa.next(&mut origin).await? {
                    assert!(matches!(
                        item.commit(index.as_ref())?,
                        Progress::Committed(_)
                    ));
                }
                TestResult::Ok(())
            },
            async {
                let item = sb.next_peer().await?.ok_or("B skipped its peer")?;
                assert!(matches!(
                    item.commit(index_b.as_ref())?,
                    Progress::Committed(_)
                ));
                while let Some(item) = sb.next(&mut other_origin).await? {
                    assert!(matches!(
                        item.commit(index_b.as_ref())?,
                        Progress::Committed(_)
                    ));
                }
                TestResult::Ok(())
            }
        )
    };
    let uploads = async {
        tokio::try_join!(
            link_a.serve(Arc::clone(&seed_a)),
            link_b.serve(Arc::clone(&seed_b))
        )
    };
    let (downloads, uploads) =
        Box::pin(timeout(LIMIT, async { tokio::join!(downloads, uploads) })).await?;
    downloads?;
    let (upload_a, upload_b) = uploads?;
    assert_eq!(upload_a.start_group, 0);
    assert_eq!(upload_b.start_group, 4);
    let stats_a = sa.contribution();
    let stats_b = sb.contribution();
    assert!(stats_a.origin_bytes < id.total_bytes);
    assert!(stats_b.origin_bytes < id.total_bytes);
    assert!(stats_a.direct_bytes > 0 && stats_b.direct_bytes > 0);
    assert_eq!(stats_a.origin_bytes, HALF);
    assert_eq!(stats_b.origin_bytes, id.total_bytes.saturating_sub(HALF));
    assert_eq!(stats_a.direct_bytes, stats_b.origin_bytes);
    assert_eq!(stats_b.direct_bytes, stats_a.origin_bytes);
    assert_eq!((stats_a.relay_bytes, stats_b.relay_bytes), (0, 0));
    drop((sa, sb));
    a.publish()?;
    b.publish()?;
    // Report real wall time on a rate-limited local fixture. Do not gate CI on
    // machine load: the deterministic gain is one service interval instead of two.
    eprintln!(
        "local origin service={SERVICE:?}; solo={solo_time:?}; cooperative pair={:?}",
        start.elapsed()
    );
    let data = net.files.read("origin")?;
    assert_eq!(net.files.read("a")?, data);
    assert_eq!(net.files.read("b")?, data);
    check_audit(&net, link_a, link_b)
}

fn check_audit(net: &Network, link_a: Exchange<'_>, link_b: Exchange<'_>) -> TestResult {
    let id = net.binding.content_id;
    let ra = SignedReceipt::sign(link_a.finish(None), &SigningKey::from_bytes(&A))?;
    let rb = SignedReceipt::sign(link_b.finish(None), &SigningKey::from_bytes(&B))?;
    assert_eq!(
        ra.reconcile(&net.ticket.payload, Some(&rb))?,
        ReceiptEvidence::Corroborated
    );
    assert_eq!(
        ra.receipt.verified_bytes,
        id.total_bytes.saturating_sub(HALF)
    );
    assert_eq!(ra.receipt.sent_bytes, HALF);
    assert_eq!(rb.receipt.verified_bytes, HALF);
    assert_eq!(rb.receipt.sent_bytes, id.total_bytes.saturating_sub(HALF));
    assert_eq!(
        net.audit.completed.lock().map_err(|_| "events")?.as_slice(),
        &[id.total_bytes, id.total_bytes]
    );
    assert_eq!(
        net.audit
            .receipts
            .lock()
            .map_err(|_| "receipts")?
            .as_slice(),
        &[ra.receipt, rb.receipt]
    );
    Ok(())
}

#[tokio::test]
async fn type_ban_aborts_pending_io_and_late_commits_and_cannot_be_undone_in_place() -> TestResult {
    let net = Network::new().await?;
    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let index = Arc::new(index);
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let mut b = net.files.task("b", &net.b.watch, net.binding)?;
    let seed = Arc::new(a.partial_seed(Arc::clone(&index))?);
    let range = a.begin_range(0, 4)?;
    let block = net.files.origin(*range.request(), Duration::ZERO).await?;
    a.commit_origin(&range, block.revision, &block.data, index.as_ref())?;
    let receive_lease = b.begin_range(0, 4)?;
    let uploader = Exchange::new(&net.a.session)?;
    let downloader = Exchange::new(&net.b.session)?;
    let (late, _) = timeout(LIMIT, async {
        tokio::try_join!(
            downloader.fetch(receive_lease),
            uploader.serve(Arc::clone(&seed))
        )
    })
    .await??;
    let mut waiting = std::pin::pin!(uploader.serve(Arc::clone(&seed)));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    net.set_script_rule(2, true)?;
    assert!(timeout(LIMIT, &mut waiting).await?.is_err());
    assert!(net.a.session.ticket().is_err());
    assert!(net.b.session.ticket().is_err());
    assert!(matches!(seed.available(), Err(XferError::ContentRevoked)));
    assert!(late.commit(&mut b).is_err());
    assert!(net.files.read("b.part")?.iter().all(|&byte| byte == 0));
    net.set_script_rule(3, false)?;
    assert!(net.a.guard.watch(net.binding).is_ok());
    assert!(matches!(a.publish(), Err(XferError::ContentRevoked)));
    assert!(matches!(
        b.begin_range(4, 4),
        Err(XferError::ContentRevoked)
    ));
    assert!(!net.files.published("a")? && !net.files.published("b")?);
    Ok(())
}

fn all() -> Availability {
    Availability {
        sequence: 7,
        ranges: std::iter::once(0..8).collect(),
    }
}

#[tokio::test]
async fn unavailable_and_departed_peer_return_work_to_origin_without_penalty() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (id, index) = compute_outboard(&data)?;
    let index = Arc::new(index);
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let b = net.files.task("b", &net.b.watch, net.binding)?;
    let empty = Arc::new(b.partial_seed(Arc::clone(&index))?);
    let link = Exchange::new(&net.a.session)?;
    let uploader = Exchange::new(&net.b.session)?;
    let mut swarm = Swarm::new(
        &mut a,
        Options {
            groups_per_request: 8,
            participants: 1,
            ..Options::default()
        },
    )?;
    swarm.offer(&link, all())?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    let (read, send) = timeout(LIMIT, async {
        tokio::join!(swarm.next(&mut origin), uploader.serve(empty))
    })
    .await?;
    assert!(matches!(
        send,
        Err(StreamError::Xfer(XferError::Unavailable))
    ));
    let failure = read?.ok_or("missing reset")?.commit(index.as_ref())?;
    assert!(matches!(
        failure,
        Progress::Retry {
            error: StreamError::RemoteReset(AppErrorCode::Unavailable),
            ..
        }
    ));
    // The same stale window must not start another transfer after failure.
    swarm.offer(&link, all())?;
    drop(b);
    drop(uploader);
    drop(net.b);
    let result = swarm
        .next(&mut origin)
        .await?
        .ok_or("missing origin")?
        .commit(index.as_ref())?;
    assert!(matches!(result, Progress::Committed(c) if c.group_count == 8));
    assert_eq!(swarm.contribution().origin_bytes, id.total_bytes);
    assert_eq!(swarm.contribution().direct_bytes, 0);
    assert_eq!(swarm.contribution().peer_failures, 1);
    assert_eq!(
        net.audit
            .bad_proofs
            .lock()
            .map_err(|_| "proofs")?
            .as_slice(),
        []
    );
    drop(swarm);
    a.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn stalled_peer_is_hedged_and_a_late_response_gets_no_credit() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (id, index) = compute_outboard(&data)?;
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let link = Exchange::new(&net.a.session)?;
    let remote = net.b.session.content()?;
    let mut swarm = Swarm::new(
        &mut a,
        Options {
            groups_per_request: 8,
            hedge_after: Duration::from_millis(10),
            ..Options::default()
        },
    )?;
    swarm.offer(&link, all())?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    let (pending, stream) = timeout(LIMIT, async {
        tokio::join!(swarm.next(&mut origin), remote.accept_bi())
    })
    .await?;
    let mut stream = stream?;
    assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
    let request = stream
        .read_to_end(fluxlink_xfer::RANGE_REQUEST_WIRE_LEN)
        .await?;
    let claimed = fluxlink_xfer::RangeRequest::decode(&request)?;
    assert_eq!(claimed.group_count, 8);
    assert!(matches!(
        pending?.ok_or("missing hedge")?.commit(&index)?,
        Progress::Committed(_)
    ));
    assert_eq!(swarm.contribution().cancelled_hedges, 1);
    assert_eq!(swarm.contribution().origin_bytes, id.total_bytes);
    assert_eq!(swarm.contribution().direct_bytes, 0);
    // A late response for the cancelled hedge is still sent, but cannot be
    // received or credited after the origin committed first.
    let late = fluxlink_xfer::encode_validated_range(&data, &index, &claimed)?;
    stream.write_all(&late).await?;
    stream.finish()?;
    assert!(swarm.next(&mut origin).await?.is_none());
    drop(swarm);
    let receipt = link.finish(None);
    assert_eq!(receipt.verified_bytes, 0);
    assert_eq!(receipt.sent_bytes, 0);
    a.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}

#[tokio::test]
async fn a_live_window_fills_a_gap_while_the_origin_is_busy() -> TestResult {
    let net = Network::new().await?;
    let id = net.binding.content_id;
    let index = Arc::new(fluxlink_xfer::import_outboard(
        id,
        net.files.read("index")?,
    )?);
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let mut b = net.files.task("b", &net.b.watch, net.binding)?;
    let seed = Arc::new(b.partial_seed(Arc::clone(&index))?);
    let tail = b.begin_range(4, 4)?;
    let block = net.files.origin(*tail.request(), Duration::ZERO).await?;
    b.commit_origin(&tail, block.revision, &block.data, index.as_ref())?;
    let link = Exchange::new(&net.a.session)?;
    let uploader = Exchange::new(&net.b.session)?;
    // Hold the real origin read at a barrier until the other interval has
    // committed. Serial source selection would never reach the second barrier.
    let started = tokio::sync::Notify::new();
    let release = tokio::sync::Notify::new();
    let mut swarm = Swarm::new(&mut a, options(0))?;
    swarm.follow(&link)?;
    let mut origin = |request| {
        let (started, release, files) = (&started, &release, &net.files);
        async move {
            started.notify_one();
            release.notified().await;
            files.origin(request, Duration::ZERO).await
        }
    };
    let upload = async {
        started.notified().await;
        uploader.announce(&seed, 1)?;
        let served = uploader.serve(seed).await?;
        TestResult::Ok(served)
    };
    let (ready, served) = timeout(LIMIT, async {
        tokio::join!(swarm.next(&mut origin), upload)
    })
    .await?;
    assert_eq!(served?.start_group, 4);
    let committed = ready?.ok_or("missing peer")?.commit(index.as_ref())?;
    assert!(matches!(committed, Progress::Committed(c) if c.start_group == 4));
    assert_eq!(swarm.contribution().origin_bytes, 0);
    release.notify_one();
    let done = timeout(LIMIT, swarm.next(&mut origin))
        .await??
        .ok_or("missing origin")?
        .commit(index.as_ref())?;
    assert!(matches!(done, Progress::Committed(c) if c.start_group == 0));
    assert_eq!(
        swarm.contribution().direct_bytes,
        id.total_bytes.saturating_sub(HALF)
    );
    assert_eq!(swarm.contribution().origin_bytes, HALF);
    drop(swarm);
    a.publish()?;
    assert_eq!(net.files.read("a")?, net.files.read("origin")?);
    Ok(())
}

#[tokio::test]
async fn a_peer_leaving_after_request_does_not_strand_its_interval() -> TestResult {
    let net = Network::new().await?;
    let id = net.binding.content_id;
    let index = fluxlink_xfer::import_outboard(id, net.files.read("index")?)?;
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let link = Exchange::new(&net.a.session)?;
    let mut swarm = Swarm::new(&mut a, Options::default())?;
    swarm.offer(&link, all())?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    let departing = async {
        let mut stream = net.b.session.content()?.accept_bi().await?;
        assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
        let request = stream
            .read_to_end(fluxlink_xfer::RANGE_REQUEST_WIRE_LEN)
            .await?;
        let request = fluxlink_xfer::RangeRequest::decode(&request)?;
        drop(stream);
        drop(net.b);
        TestResult::Ok(request)
    };
    let (result, requested) = timeout(LIMIT, async {
        tokio::join!(swarm.next(&mut origin), departing)
    })
    .await?;
    assert_eq!(requested?.byte_range()?, 0..id.total_bytes);
    let retry = result?.ok_or("missing failure")?.commit(&index)?;
    assert!(matches!(retry, Progress::Retry { error, .. } if !error.should_penalize_peer()));
    swarm.disconnect(link.remote());
    let committed = swarm
        .next(&mut origin)
        .await?
        .ok_or("missing replacement")?
        .commit(&index)?;
    assert!(matches!(committed, Progress::Committed(_)));
    assert_eq!(swarm.contribution().origin_bytes, id.total_bytes);
    assert_eq!(swarm.contribution().direct_bytes, 0);
    drop(swarm);
    a.publish()?;
    assert_eq!(net.files.read("a")?, net.files.read("origin")?);
    Ok(())
}

#[tokio::test]
async fn imported_index_is_not_a_trust_anchor() -> TestResult {
    let net = Network::new().await?;
    let id = net.binding.content_id;
    assert!(matches!(
        fluxlink_xfer::import_outboard(id, Vec::new()),
        Err(XferError::UnverifiedRange)
    ));
    let mut nodes = net.files.read("index")?;
    *nodes.first_mut().ok_or("empty index")? ^= 1;
    let damaged = Arc::new(fluxlink_xfer::import_outboard(id, nodes)?);
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let seed = a.partial_seed(Arc::clone(&damaged))?;
    let lease = a.begin_range(0, 1)?;
    let range = net.files.origin(*lease.request(), Duration::ZERO).await?;
    let result = a.commit_origin(&lease, range.revision, &range.data, damaged.as_ref());
    assert_eq!(result, Err(XferError::UnverifiedRange));
    assert_eq!(seed.available()?, []);
    assert_eq!(seed.encode(lease.request()), Err(XferError::Unavailable));
    assert_eq!(a.publish(), Err(XferError::IncompleteDownload));
    Ok(())
}

#[tokio::test]
async fn external_leases_report_range_limit_until_released() -> TestResult {
    let net = Network::new().await?;
    let mut task = net.files.task("blocked", &net.a.watch, net.binding)?;
    let mut leases = (0..256)
        .map(|_| task.begin_range(0, 1))
        .collect::<Result<Vec<_>, _>>()?;
    let mut swarm = Swarm::new(&mut task, options(0))?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    assert!(matches!(
        timeout(LIMIT, swarm.next(&mut origin)).await?,
        Err(SwarmError::Task(XferError::RangeLimit))
    ));
    drop(leases.pop());
    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let progress = timeout(LIMIT, swarm.next(&mut origin))
        .await??
        .ok_or("missing origin request")?
        .commit(&index)?;
    assert!(matches!(progress, Progress::Committed(_)));
    Ok(())
}

#[tokio::test]
async fn saturated_downloads_leave_the_last_gap_for_origin() -> TestResult {
    /// One request can cover the whole file, and its reply fills the smallest budget.
    const GROUPS: u32 = 256;
    /// Where the last four groups start.
    const GAP: u32 = GROUPS - 4;
    set_download_budget(0);
    let net = Network::with_file(B, GROUPS.into()).await?;
    let link = Exchange::new(&net.a.session)?;
    let mut task = net.files.task("blocked", &net.a.watch, net.binding)?;
    let (_, index) = compute_outboard(&net.files.read("origin")?)?;
    let first = task.begin_range(0, GAP)?;
    let block = net.files.origin(*first.request(), Duration::ZERO).await?;
    task.commit_origin(&first, block.revision, &block.data, &index)?;
    // Poll a real range read of another task up to its first I/O wait and hold its memory.
    let mut full = net.files.task("full", &net.a.watch, net.binding)?;
    let mut pending = Box::pin(link.fetch(full.begin_range(0, GROUPS)?));
    assert!(
        pending
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    assert!(matches!(
        link.fetch(task.begin_range(GAP.into(), 1)?).await,
        Err(StreamError::Busy)
    ));
    let mut swarm = Swarm::new(&mut task, options(0))?;
    swarm.offer(
        &link,
        Availability {
            sequence: 0,
            ranges: std::iter::once(0..u64::from(GROUPS)).collect(),
        },
    )?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    let progress = timeout(LIMIT, swarm.next(&mut origin))
        .await??
        .ok_or("missing origin fallback")?
        .commit(&index)?;
    assert!(matches!(
        progress,
        Progress::Committed(c) if c.start_group == u64::from(GAP) && c.group_count == GROUPS - GAP
    ));
    let done = swarm.contribution();
    assert_eq!((done.direct_bytes, done.peer_failures), (0, 0));
    assert!(done.origin_bytes > 0);
    assert!(timeout(LIMIT, swarm.next(&mut origin)).await??.is_none());
    drop(pending);
    Ok(())
}

#[tokio::test]
async fn isolated_sessions_do_not_consume_active_peer_slots() -> TestResult {
    let healthy = Network::new().await?;
    let mut peers = Vec::new();
    for byte in 40..56 {
        peers.push(Network::with_responder([byte; 32]).await?);
    }
    let links = peers
        .iter()
        .map(|net| Exchange::new(&net.a.session))
        .collect::<Result<Vec<_>, _>>()?;
    let good = Exchange::new(&healthy.a.session)?;
    let mut task = healthy
        .files
        .task("receiver", &healthy.a.watch, healthy.binding)?;
    let mut swarm = Swarm::new(&mut task, options(0))?;
    let data = healthy.files.read("origin")?;
    let (_, index) = compute_outboard(&data)?;
    for (link, net) in links.iter().zip(&peers) {
        swarm.offer(link, all())?;
        let (pending, sent) = timeout(LIMIT, async {
            tokio::join!(swarm.next_peer(), send_corrupt(net, &data))
        })
        .await?;
        sent?;
        let progress = pending?.ok_or("missing corrupt response")?.commit(&index)?;
        assert!(matches!(progress, Progress::Retry { error, .. } if error.should_penalize_peer()));
        swarm.disconnect(link.remote());
    }
    swarm.offer(&good, all())?;
    for link in &links {
        assert!(matches!(swarm.follow(link), Err(SwarmError::Offer)));
    }
    Ok(())
}

async fn send_corrupt(net: &Network, data: &[u8]) -> TestResult {
    let (_, index) = compute_outboard(data)?;
    let mut stream = net.b.session.content()?.accept_bi().await?;
    assert_eq!(stream.read_kind().await?, Some(StreamKind::Range));
    let wire = stream
        .read_to_end(fluxlink_xfer::RANGE_REQUEST_WIRE_LEN)
        .await?;
    let request = fluxlink_xfer::RangeRequest::decode(&wire)?;
    let mut reply = fluxlink_xfer::encode_validated_range(data, &index, &request)?
        .try_into_mut()
        .map_err(|_| "shared reply")?;
    *reply.last_mut().ok_or("empty verified range")? ^= 1;
    stream.write_all(&reply).await?;
    stream.finish()?;
    Ok(())
}

#[tokio::test]
async fn bad_bao_leaf_isolates_only_the_sender_and_reassigns_work() -> TestResult {
    let net = Network::new().await?;
    let data = net.files.read("origin")?;
    let (id, index) = compute_outboard(&data)?;
    let mut a = net.files.task("a", &net.a.watch, net.binding)?;
    let link = Exchange::new(&net.a.session)?;
    let mut swarm = Swarm::new(
        &mut a,
        Options {
            groups_per_request: 8,
            ..Options::default()
        },
    )?;
    swarm.offer(&link, all())?;
    let mut origin = |request| net.files.origin(request, Duration::ZERO);
    let corrupt = send_corrupt(&net, &data);
    let (pending, sent) = timeout(LIMIT, async {
        tokio::join!(swarm.next(&mut origin), corrupt)
    })
    .await?;
    sent?;
    let failure = pending?.ok_or("missing peer response")?.commit(&index)?;
    assert!(matches!(failure, Progress::Retry { error, .. } if error.should_penalize_peer()));
    assert!(matches!(swarm.offer(&link, all()), Err(SwarmError::Offer)));
    assert_eq!(
        net.audit
            .bad_proofs
            .lock()
            .map_err(|_| "proofs")?
            .as_slice(),
        &[link.remote()]
    );
    drop(swarm);
    let mut swarm = Swarm::new(&mut a, Options::default())?;
    assert!(matches!(swarm.offer(&link, all()), Err(SwarmError::Offer)));
    assert!(matches!(swarm.follow(&link), Err(SwarmError::Offer)));
    let recovered = swarm
        .next(&mut origin)
        .await?
        .ok_or("missing origin recovery")?
        .commit(&index)?;
    assert!(matches!(recovered, Progress::Committed(_)));
    assert_eq!(swarm.contribution().origin_bytes, id.total_bytes);
    assert_eq!(swarm.contribution().direct_bytes, 0);
    drop(swarm);
    a.publish()?;
    assert_eq!(net.files.read("a")?, data);
    Ok(())
}
