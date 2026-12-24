//! Sending and receiving on one connection at the same time.
//!
//! [`Stream`]'s own methods take the whole connection, so whoever sends
//! can't receive until the data is out. Two sides that both send a lot then
//! wait for each other to read, forever. [`Duplex`] borrows the connection
//! for both directions: run its [`send_raw`](Duplex::send_raw) and
//! [`next`](Duplex::next) side by side in one task.
//!
//! A send that is dropped before it finished has either not begun or has its
//! message in the connection's buffer, from where the next send takes it
//! along. The encryption's counters therefore stay right, and the connection
//! can be used on after the `Duplex` is gone.

use crate::{bail, bytes::BytesMut, timeout, ResultType, Stream};
use futures::future::poll_fn;
use std::{
    future::Future,
    io::Error,
    sync::{Mutex, MutexGuard},
    task::Poll,
};

/// A connection borrowed for sending and receiving at the same time.
pub struct Duplex<'a>(Mutex<&'a mut Stream>);

impl<'a> Duplex<'a> {
    pub fn new(stream: &'a mut Stream) -> Self {
        Self(Mutex::new(stream))
    }

    /// Never held across an await, so this waits for nobody.
    fn stream(&self) -> MutexGuard<'_, &'a mut Stream> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sends `msg` as [`Stream::send_raw`] does, encrypted on a secured
    /// connection and within the connection's send timeout.
    pub async fn send_raw(&self, msg: Vec<u8>) -> ResultType<()> {
        #[cfg(feature = "webrtc")]
        {
            let webrtc = self.stream().get_webrtc_stream();
            if let Some(mut webrtc) = webrtc {
                return webrtc.send_raw(msg).await;
            }
        }
        let ms = self.stream().send_timeout();
        let send = async {
            let mut msg = Some(msg);
            poll_fn(|cx| {
                let mut stream = self.stream();
                if msg.is_some() {
                    match stream.poll_send_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        other => return other,
                    }
                    if let Some(msg) = msg.take() {
                        stream.start_send_raw(msg)?;
                    }
                }
                stream.poll_send_flush(cx)
            })
            .await
        };
        if ms == 0 {
            return send.await;
        }
        match timeout(ms, send).await {
            Ok(sent) => sent,
            Err(_) => bail!("The other side took nothing for {ms} ms"),
        }
    }

    /// The next message, as [`Stream::next`].
    pub async fn next(&self) -> Option<Result<BytesMut, Error>> {
        #[cfg(feature = "webrtc")]
        {
            let webrtc = self.stream().get_webrtc_stream();
            if let Some(mut webrtc) = webrtc {
                return webrtc.next().await;
            }
        }
        poll_fn(|cx| {
            let mut stream = self.stream();
            // A new future each time: `next` keeps nothing of its own, what
            // has arrived so far stays in the connection
            let next = stream.next();
            futures::pin_mut!(next);
            next.poll(cx)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sodiumoxide::{self, crypto::secretbox},
        tcp::FramedStream,
        tokio::{
            self,
            net::{TcpListener, TcpStream},
        },
    };

    async fn ends() -> (Stream, Stream) {
        sodiumoxide::init().unwrap();
        let key = secretbox::gen_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let one = TcpStream::connect(listener.local_addr().unwrap());
        let (one, two) = tokio::join!(one, listener.accept());
        let stream = |socket: TcpStream| {
            let addr = socket.local_addr().unwrap();
            let mut stream = FramedStream::from(socket, addr);
            stream.set_key(key.clone());
            Stream::Tcp(stream)
        };
        (stream(one.unwrap()), stream(two.unwrap().0))
    }

    const PIECE: usize = 64 * 1024;
    /// More than the sockets take in while nobody reads.
    const PIECES: usize = 256;

    async fn send_and_receive(stream: &mut Stream) {
        let stream = Duplex::new(stream);
        let send = async {
            for i in 0..PIECES {
                stream.send_raw(vec![i as u8; PIECE]).await.unwrap();
            }
        };
        let receive = async {
            for i in 0..PIECES {
                let got = stream.next().await.unwrap().unwrap();
                assert!(got.len() == PIECE && got.iter().all(|b| *b == i as u8));
            }
        };
        tokio::join!(send, receive);
    }

    #[tokio::test]
    async fn two_sides_that_both_send_a_lot_finish() {
        let (mut one, mut two) = ends().await;
        timeout(60_000, async {
            tokio::join!(send_and_receive(&mut one), send_and_receive(&mut two))
        })
        .await
        .expect("both sides wait for each other");
    }

    /// The other side can read what comes after a send that was given up.
    #[tokio::test]
    async fn a_send_that_was_dropped_leaves_the_connection_usable() {
        let (mut one, mut two) = ends().await;
        let mut sent = 0u32;
        {
            let one = Duplex::new(&mut one);
            while timeout(100, one.send_raw([sent.to_le_bytes().to_vec(), vec![0; PIECE]].concat())).await.is_ok() {
                sent += 1;
            }
        }
        let last = async { one.send_raw(b"last".to_vec()).await.unwrap() };
        let read = async {
            let mut next = 0u32;
            loop {
                let got = two.next().await.unwrap().unwrap();
                if &got[..] == b"last" {
                    // The one that was given up came through or never began
                    assert!(next == sent || next == sent + 1, "{next} of {sent}");
                    return;
                }
                assert_eq!(got[..4], next.to_le_bytes());
                next += 1;
            }
        };
        timeout(20_000, async { tokio::join!(last, read) }).await.unwrap();
    }
}
