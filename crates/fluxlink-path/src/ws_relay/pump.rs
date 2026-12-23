//! Moves datagrams between bounded queues and one `WebSocket`, in a single task.

use std::fmt;
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_tungstenite::tungstenite;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, WebSocket};
use tungstenite::{Error, Message};

use super::WsRelayError;

/// A quiet tunnel is pinged this often. Many proxies cut connections that are idle for longer.
const PING_INTERVAL: Duration = Duration::from_secs(15);
/// Intervals without any sign of life, or without progress of a blocked write.
const MAX_SILENCE: u32 = 3;
/// Messages per direction before the other one gets its turn.
const BATCH: usize = 64;
/// Time for the last datagrams and the closing handshake.
const LINGER: Duration = Duration::from_secs(2);

/// `WebSocket` code is synchronous. This maps `Pending` to `WouldBlock` for the one task that
/// drives both directions.
#[derive(Debug)]
pub(super) struct Blocking<S> {
    stream: S,
    waker: Waker,
    /// Whether the stream has taken bytes since the last check.
    progress: bool,
}

impl<S> Blocking<S> {
    pub(super) fn new(stream: S) -> Self {
        Self {
            stream,
            waker: Waker::noop().clone(),
            progress: false,
        }
    }

    pub(super) fn wake_with(&mut self, waker: &Waker) {
        self.waker.clone_from(waker);
    }
}

fn blocking<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
    }
}

impl<S: AsyncRead + Unpin> Read for Blocking<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf = ReadBuf::new(buf);
        let mut cx = Context::from_waker(&self.waker);
        blocking(Pin::new(&mut self.stream).poll_read(&mut cx, &mut buf))?;
        Ok(buf.filled().len())
    }
}

impl<S: AsyncWrite + Unpin> Write for Blocking<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut cx = Context::from_waker(&self.waker);
        match blocking(Pin::new(&mut self.stream).poll_write(&mut cx, buf))? {
            // The handshake code relies on progress.
            0 if !buf.is_empty() => Err(io::ErrorKind::WriteZero.into()),
            written => {
                self.progress = true;
                Ok(written)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut cx = Context::from_waker(&self.waker);
        blocking(Pin::new(&mut self.stream).poll_flush(&mut cx))
    }
}

/// One established tunnel.
pub struct Tunnel<S> {
    socket: WebSocket<Blocking<S>>,
    /// Written messages may still be in a buffer.
    unflushed: bool,
    /// Something arrived since the last check.
    heard: bool,
}

impl<S> fmt::Debug for Tunnel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel").finish_non_exhaustive()
    }
}

/// `None` if the operation has to wait for the stream.
fn unblocked<T>(result: Result<T, Error>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tunnel<S> {
    pub(super) const fn new(socket: WebSocket<Blocking<S>>) -> Self {
        Self {
            socket,
            unflushed: false,
            heard: false,
        }
    }

    /// Sends what arrives on `outbound` and passes received datagrams to `deliver`, which must
    /// not block. Ends when the other side closes the tunnel, or some time after the last
    /// sender of `outbound` is gone, once the queue has been written. Dropping the future cuts
    /// the tunnel.
    pub async fn run(
        self,
        outbound: mpsc::Receiver<Bytes>,
        deliver: impl FnMut(Bytes),
    ) -> Result<(), WsRelayError> {
        self.run_with(PING_INTERVAL, outbound, deliver).await
    }

    async fn run_with(
        mut self,
        ping_interval: Duration,
        mut outbound: mpsc::Receiver<Bytes>,
        mut deliver: impl FnMut(Bytes),
    ) -> Result<(), WsRelayError> {
        let mut clock = interval(ping_interval);
        clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick is immediate.
        clock.tick().await;
        let (mut silent, mut stalled) = (0_u32, 0_u32);
        loop {
            tokio::select! {
                ended = poll_fn(|cx| self.poll(cx, &mut outbound, &mut deliver)) => {
                    if ended? == End::Closed {
                        return Ok(());
                    }
                    break;
                }
                _ = clock.tick() => {}
            }
            let progress = std::mem::take(&mut self.socket.get_mut().progress);
            stalled = if self.unflushed && !progress {
                stalled.saturating_add(1)
            } else {
                0
            };
            if std::mem::take(&mut self.heard) {
                silent = 0;
            } else {
                silent = silent.saturating_add(1);
                // Behind a blocked write a ping would only grow the buffer.
                if !self.unflushed {
                    self.unflushed = true;
                    unblocked(self.socket.write(Message::Ping(Bytes::new())))?;
                }
            }
            if silent >= MAX_SILENCE || stalled >= MAX_SILENCE {
                return Err(WsRelayError::Unresponsive);
            }
        }
        // Without the wait for the other side, unread data in the stream would turn the close
        // into a reset, which can destroy the last datagrams on their way.
        let _abandoned = timeout(LINGER, poll_fn(|cx| self.poll_close(cx))).await;
        Ok(())
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        outbound: &mut mpsc::Receiver<Bytes>,
        deliver: &mut impl FnMut(Bytes),
    ) -> Poll<Result<End, WsRelayError>> {
        self.socket.get_mut().wake_with(cx.waker());
        if self.receive(cx, deliver)? {
            return Poll::Ready(Ok(End::Closed));
        }
        loop {
            // Nothing leaves the queue while the stream blocks, so that the excess is dropped
            // where it enters.
            if self.unflushed && unblocked(self.socket.flush())?.is_none() {
                return Poll::Pending;
            }
            self.unflushed = false;
            for _ in 0..BATCH {
                match outbound.poll_recv(cx) {
                    Poll::Ready(Some(packet)) => {
                        self.unflushed = true;
                        if unblocked(self.socket.write(Message::Binary(packet)))?.is_none() {
                            break;
                        }
                    }
                    Poll::Ready(None) => return Poll::Ready(Ok(End::Finished)),
                    Poll::Pending => break,
                }
            }
            if !self.unflushed {
                return Poll::Pending;
            }
        }
    }

    /// Whether the other side has closed the tunnel.
    fn receive(
        &mut self,
        cx: &mut Context<'_>,
        deliver: &mut impl FnMut(Bytes),
    ) -> Result<bool, WsRelayError> {
        for _ in 0..BATCH {
            // This also answers pings.
            let message = match unblocked(self.socket.read()) {
                Ok(Some(message)) => message,
                Ok(None) => return Ok(false),
                Err(Error::ConnectionClosed) => return Ok(true),
                Err(error) => {
                    if matches!(error, Error::Capacity(_)) {
                        self.refuse(CloseCode::Size);
                    }
                    return Err(error.into());
                }
            };
            self.heard = true;
            match message {
                Message::Binary(packet) => {
                    if !packet.is_empty() {
                        deliver(packet);
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => {
                    // Sends the queued answer, if the stream takes it at once.
                    let _closed = self.socket.flush();
                    return Ok(true);
                }
                Message::Text(_) | Message::Frame(_) => {
                    self.refuse(CloseCode::Unsupported);
                    return Err(WsRelayError::NotBinary);
                }
            }
        }
        cx.waker().wake_by_ref();
        Ok(false)
    }

    /// Tells the other side the reason, if the stream takes it at once.
    fn refuse(&mut self, code: CloseCode) {
        let reason = CloseFrame {
            code,
            reason: "".into(),
        };
        let _best_effort = self.socket.close(Some(reason));
    }

    /// Writes the rest, closes, and discards what arrives until the other side closes too.
    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.socket.get_mut().wake_with(cx.waker());
        // Queues the close frame only once.
        let _blocked = unblocked(self.socket.close(None))?;
        loop {
            match unblocked(self.socket.read())? {
                Some(Message::Close(_)) => return Poll::Ready(Ok(())),
                Some(_) => {}
                None => return Poll::Pending,
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum End {
    /// By the other side.
    Closed,
    /// The queue has no more senders and is empty.
    Finished,
}

#[cfg(test)]
mod tests {
    use std::pin::pin;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tungstenite::protocol::Role;

    use super::super::{MAX_MESSAGE, QUEUE_DEPTH, config};
    use super::*;

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const LIMIT: Duration = Duration::from_secs(5);
    const NEVER: Duration = Duration::from_secs(3600);

    fn tunnel(stream: DuplexStream, role: Role) -> Tunnel<DuplexStream> {
        let socket = WebSocket::from_raw_socket(Blocking::new(stream), role, Some(config()));
        Tunnel::new(socket)
    }

    /// A masked client frame with a zero key, so that the payload stays readable.
    fn frame(first: u8, payload: &[u8]) -> Test<Vec<u8>> {
        let mut frame = vec![first];
        if let Ok(short @ 0..=125) = u8::try_from(payload.len()) {
            frame.push(0x80 | short);
        } else {
            frame.push(0x80 | 0x7e);
            frame.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
        }
        frame.extend_from_slice(&[0; 4]);
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// What the relay's side makes of `input`, and what it delivered before.
    async fn receive(input: &[u8]) -> Test<(Result<(), WsRelayError>, Vec<Bytes>)> {
        let (mut client, server) = duplex(64 * 1024);
        client.write_all(input).await?;
        client.shutdown().await?;
        let (_open, outbound) = mpsc::channel(1);
        let mut delivered = Vec::new();
        let run = tunnel(server, Role::Server).run(outbound, |packet| delivered.push(packet));
        let result = timeout(LIMIT, run).await?;
        Ok((result, delivered))
    }

    #[tokio::test]
    async fn only_whole_binary_messages_within_the_limit_are_delivered() -> Test {
        let largest = vec![7; MAX_MESSAGE];
        let mut input = frame(0x82, &largest)?;
        // An empty message is not a datagram. A fragmented one within the limit is.
        input.extend(frame(0x82, b"")?);
        input.extend(frame(0x02, b"ab")?);
        input.extend(frame(0x80, b"cd")?);
        input.extend(frame(0x88, b"")?);
        let (result, delivered) = receive(&input).await?;
        result?;
        assert_eq!(delivered, [largest.as_slice(), b"abcd"]);

        let half = vec![7; MAX_MESSAGE / 2 + 1];
        let oversized = frame(0x82, &vec![7; MAX_MESSAGE + 1])?;
        let fragments = [frame(0x02, &half)?, frame(0x80, &half)?].concat();
        for input in [oversized, fragments] {
            let (result, delivered) = receive(&input).await?;
            assert!(
                matches!(&result, Err(WsRelayError::WebSocket(error))
                    if matches!(**error, Error::Capacity(_))),
                "{result:?}"
            );
            assert_eq!(delivered, [] as [Bytes; 0]);
        }

        let (result, _) = receive(&frame(0x81, b"text")?).await?;
        assert!(matches!(result, Err(WsRelayError::NotBinary)), "{result:?}");
        // Reserved opcode, unmasked client frame, and an end without a close frame.
        for garbage in [&frame(0x83, b"x")?[..], &[0x82, 1, 0], &[]] {
            let (result, delivered) = receive(garbage).await?;
            assert!(
                matches!(&result, Err(WsRelayError::WebSocket(error))
                    if matches!(**error, Error::Protocol(_))),
                "{result:?}"
            );
            assert_eq!(delivered, [] as [Bytes; 0]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_queue_is_written_before_the_tunnel_closes() -> Test {
        let (left, right) = duplex(4096);
        let (send, outbound) = mpsc::channel(QUEUE_DEPTH);
        for n in 0..QUEUE_DEPTH {
            send.try_send(Bytes::from(vec![u8::try_from(n)?; 1000]))?;
        }
        drop(send);
        let (_open, idle) = mpsc::channel(1);
        let mut delivered = Vec::new();
        let (written, received) = timeout(LIMIT, async {
            tokio::join!(
                tunnel(left, Role::Client).run(outbound, |_| {}),
                tunnel(right, Role::Server).run(idle, |packet| delivered.push(packet)),
            )
        })
        .await?;
        written?;
        received?;
        assert_eq!(delivered.len(), QUEUE_DEPTH);
        for (n, packet) in delivered.iter().enumerate() {
            assert_eq!(*packet, vec![u8::try_from(n)?; 1000]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_blocked_stream_takes_only_a_bounded_amount_from_the_queue() -> Test {
        let (_unread, stream) = duplex(1024);
        let (send, outbound) = mpsc::channel(QUEUE_DEPTH);
        let mut run = pin!(tunnel(stream, Role::Server).run_with(NEVER, outbound, |_| {}));
        let mut accepted = 0_usize;
        // Many times what queue and buffers can hold.
        for _ in 0..QUEUE_DEPTH * 10 {
            if send.try_send(Bytes::from_static(&[0; 1200])).is_ok() {
                accepted = accepted.saturating_add(1);
            }
            let polled = timeout(Duration::ZERO, run.as_mut()).await;
            assert!(polled.is_err(), "{polled:?}");
        }
        assert!(accepted >= QUEUE_DEPTH);
        assert!(accepted <= QUEUE_DEPTH + 64 * 1024 / 1200, "{accepted}");
        Ok(())
    }

    #[tokio::test]
    async fn an_unresponsive_peer_is_given_up_but_a_quiet_one_is_not() -> Test {
        let ping = Duration::from_millis(40);
        // Reads everything, but never answers.
        let (mut mute, stream) = duplex(1024);
        let (_open, outbound) = mpsc::channel(1);
        let run = tunnel(stream, Role::Server).run_with(ping, outbound, |_| {});
        let mut seen = Vec::new();
        let (result, read) = timeout(LIMIT, async {
            tokio::join!(run, mute.read_to_end(&mut seen))
        })
        .await?;
        assert!(
            matches!(result, Err(WsRelayError::Unresponsive)),
            "{result:?}"
        );
        read?;
        assert_eq!(seen.get(..2), Some([0x89, 0].as_slice()));

        // Sends pings, but never reads, so that a datagram blocks forever.
        let (mut deaf, stream) = duplex(64);
        let (send, outbound) = mpsc::channel(1);
        send.try_send(Bytes::from_static(&[0; 1200]))?;
        let run = tunnel(stream, Role::Server).run_with(ping, outbound, |_| {});
        let pinging = async {
            let mut clock = interval(ping / 4);
            while deaf.write_all(&[0x89, 0x80, 0, 0, 0, 0]).await.is_ok() {
                clock.tick().await;
            }
        };
        let (result, ()) = timeout(LIMIT, async { tokio::join!(run, pinging) }).await?;
        assert!(
            matches!(result, Err(WsRelayError::Unresponsive)),
            "{result:?}"
        );

        // Neither side has data, and only the server pings.
        let (left, right) = duplex(1024);
        let (_open_left, left_queue) = mpsc::channel(1);
        let (_open_right, right_queue) = mpsc::channel(1);
        let quiet = async {
            tokio::join!(
                tunnel(left, Role::Client).run_with(NEVER, left_queue, |_| {}),
                tunnel(right, Role::Server).run_with(ping, right_queue, |_| {}),
            )
        };
        assert!(timeout(ping * 10, quiet).await.is_err());
        Ok(())
    }
}
