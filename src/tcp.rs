use crate::{bail, bytes_codec::BytesCodec, ResultType, config::Socks5Server, proxy::Proxy};
use anyhow::Context as AnyhowCtx;
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use protobuf::Message;
use sodiumoxide::crypto::{
    box_, generichash,
    secretbox::{self, Key, Nonce},
};
use std::{
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpListener, TcpSocket, ToSocketAddrs},
};
use tokio_socks::IntoTargetAddr;
use tokio_util::codec::Framed;

pub trait TcpStreamTrait: AsyncRead + AsyncWrite + Unpin {}
pub struct DynTcpStream(pub Box<dyn TcpStreamTrait + Send + Sync>);

/// The newest key exchange version this build speaks. Version 0 is the original scheme, and
/// what an absent field means: one key for both directions. Version 1 splits the exchanged key
/// into one per direction, the way Noise splits its cipher states after the handshake, binds
/// the handshake transcript into both, and keeps the nonce layout.
pub const KX_VERSION_LATEST: u32 = 1;

/// Prefix of what the server signs as `KxParams`. The same key signs other messages, and a
/// protobuf carries no type of its own, so the prefix is what keeps them apart.
pub const KX_PARAMS_DOMAIN: &[u8] = b"rdkx-params";

/// The version to run against a peer that advertised `advertised`: the highest both sides
/// support.
#[inline]
pub fn kx_version_for(advertised: u32) -> u32 {
    advertised.min(KX_VERSION_LATEST)
}

const KX_SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const KX_SPLIT_INITIATOR: u8 = 1;
const KX_SPLIT_RESPONDER: u8 = 2;

/// What both sides saw during the key exchange, each from its own side of the wire, mixed
/// into the split keys.
pub struct KxTranscript<'a> {
    /// The ephemeral public key of the side that sent the sealed key.
    pub initiator_pk: &'a [u8],
    /// The ephemeral public key the sealed key was sealed to.
    pub responder_pk: &'a [u8],
    /// The version the responder advertised: what it sent, what the initiator received.
    pub advertised: u32,
    /// The version the initiator picked.
    pub picked: u32,
}

/// The sending key, the send and receive counters, and the receiving key where it differs.
#[derive(Clone)]
pub struct Encrypt(pub Key, pub u64, pub u64, Option<Key>);

pub struct FramedStream(
    pub Framed<DynTcpStream, BytesCodec>,
    pub SocketAddr,
    pub Option<Encrypt>,
    pub u64,
);

impl Deref for FramedStream {
    type Target = Framed<DynTcpStream, BytesCodec>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FramedStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for DynTcpStream {
    type Target = Box<dyn TcpStreamTrait + Send + Sync>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DynTcpStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub(crate) fn new_socket(addr: std::net::SocketAddr, reuse: bool) -> Result<TcpSocket, std::io::Error> {
    let socket = match addr {
        std::net::SocketAddr::V4(..) => TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    if reuse {
        // windows has no reuse_port, but its reuse_address
        // almost equals to unix's reuse_port + reuse_address,
        // though may introduce nondeterministic behavior
        // illumos has no support for SO_REUSEPORT
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuseport(true).ok();
        socket.set_reuseaddr(true).ok();
    }
    socket.bind(addr)?;
    Ok(socket)
}

/// A failed connection to a name that resolved to more than one address.
#[derive(Debug)]
pub struct TcpConnectError {
    target: String,
    attempts: Vec<(SocketAddr, anyhow::Error)>,
}

impl TcpConnectError {
    pub fn attempts(&self) -> &[(SocketAddr, anyhow::Error)] {
        &self.attempts
    }
}

impl std::fmt::Display for TcpConnectError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Failed to connect to {}", self.target)?;
        for (addr, error) in &self.attempts {
            write!(formatter, "; {addr}: {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for TcpConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.attempts.last().map(|(_, error)| error.as_ref())
    }
}

impl FramedStream {
    pub async fn new<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        let addresses = lookup_host(&remote_addr).await?;
        Self::connect_to_addresses(&remote_addr, addresses, local_addr, ms_timeout).await
    }

    async fn connect_to_addresses(
        target: impl std::fmt::Display,
        addresses: impl IntoIterator<Item = SocketAddr>,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        let mut attempts = Vec::new();
        for remote_addr in addresses {
            let local = if let Some(addr) = local_addr {
                addr
            } else {
                crate::config::Config::get_any_listen_addr(remote_addr.is_ipv4())
            };
            let result: ResultType<_> = async {
                let socket = new_socket(local, true)?;
                Ok(super::timeout(ms_timeout, socket.connect(remote_addr)).await??)
            }
            .await;
            match result {
                Ok(stream) => {
                    stream.set_nodelay(true).ok();
                    let addr = stream.local_addr()?;
                    return Ok(Self(
                        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
                        addr,
                        None,
                        0,
                    ));
                }
                Err(error) => attempts.push((remote_addr, error)),
            }
        }
        match attempts.len() {
            0 => bail!("Failed to connect to {target}"),
            1 => {
                let (_, error) = attempts.pop().unwrap();
                let message = format!("Failed to connect to {target}: {error}");
                Err(error.context(message))
            }
            _ => Err(TcpConnectError {
                target: target.to_string(),
                attempts,
            }
            .into()),
        }
    }

    pub async fn connect<'t, T>(
        target: T,
        local_addr: Option<SocketAddr>,
        proxy_conf: &Socks5Server,
        ms_timeout: u64,
    ) -> ResultType<Self>
    where
        T: IntoTargetAddr<'t>,
    {
        let proxy = Proxy::from_conf(proxy_conf, Some(ms_timeout))?;
        proxy.connect::<T>(target, local_addr).await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.1
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.3 = ms;
    }

    pub fn from(stream: impl TcpStreamTrait + Send + Sync + 'static, addr: SocketAddr) -> Self {
        Self(
            Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
            addr,
            None,
            0,
        )
    }

    pub fn set_raw(&mut self) {
        self.0.codec_mut().set_raw();
        self.2 = None;
    }

    pub fn is_secured(&self) -> bool {
        self.2.is_some()
    }

    #[inline]
    pub async fn send(&mut self, msg: &impl Message) -> ResultType<()> {
        self.send_raw(msg.write_to_bytes()?).await
    }

    #[inline]
    pub async fn send_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        let mut msg = msg;
        if let Some(key) = self.2.as_mut() {
            msg = key.enc(&msg);
        }
        self.send_bytes(bytes::Bytes::from(msg)).await?;
        Ok(())
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: Bytes) -> ResultType<()> {
        if self.3 > 0 {
            super::timeout(self.3, self.0.send(bytes)).await??;
        } else {
            self.0.send(bytes).await?;
        }
        Ok(())
    }

    /// The parts of a send for duplex.rs: ready for a message, take it (and
    /// encrypt it), write out what was taken.
    pub(crate) fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        SinkExt::<Bytes>::poll_ready_unpin(&mut self.0, cx).map_err(Into::into)
    }

    pub(crate) fn start_send_raw(&mut self, mut msg: Vec<u8>) -> ResultType<()> {
        if let Some(key) = self.2.as_mut() {
            msg = key.enc(&msg);
        }
        Ok(self.0.start_send_unpin(Bytes::from(msg))?)
    }

    pub(crate) fn poll_send_flush(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        SinkExt::<Bytes>::poll_flush_unpin(&mut self.0, cx).map_err(Into::into)
    }

    #[inline]
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        let mut res = self.0.next().await;
        if let Some(Ok(bytes)) = res.as_mut() {
            if let Some(key) = self.2.as_mut() {
                if let Err(err) = key.dec(bytes) {
                    return Some(Err(err));
                }
            }
        }
        res
    }

    #[inline]
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = super::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }

    pub fn set_key(&mut self, key: Key) {
        self.2 = Some(Encrypt::new(key));
    }

    pub fn set_key_split(
        &mut self,
        key: Key,
        is_initiator: bool,
        t: &KxTranscript,
    ) -> ResultType<()> {
        self.2 = Some(Encrypt::new_split(key, is_initiator, t)?);
        Ok(())
    }

    pub fn set_session_keys(&mut self, keys: crate::kx2::SessionKeys) {
        self.2 = Some(Encrypt::new_pair(keys));
    }

    fn get_nonce(seqnum: u64) -> Nonce {
        let mut nonce = Nonce([0u8; secretbox::NONCEBYTES]);
        nonce.0[..std::mem::size_of_val(&seqnum)].copy_from_slice(&seqnum.to_le_bytes());
        nonce
    }
}

const DEFAULT_BACKLOG: u32 = 128;

pub async fn new_listener<T: ToSocketAddrs>(addr: T, reuse: bool) -> ResultType<TcpListener> {
    if !reuse {
        Ok(TcpListener::bind(addr).await?)
    } else {
        let addr = lookup_host(&addr)
            .await?
            .next()
            .context("could not resolve to any address")?;
        new_socket(addr, true)?
            .listen(DEFAULT_BACKLOG)
            .map_err(anyhow::Error::msg)
    }
}

pub async fn listen_any(port: u16) -> ResultType<TcpListener> {
    if let Ok(mut socket) = TcpSocket::new_v6() {
        #[cfg(unix)]
        {
            // illumos has no support for SO_REUSEPORT
            #[cfg(not(target_os = "illumos"))]
            socket.set_reuseport(true).ok();
            socket.set_reuseaddr(true).ok();
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            let raw_fd = socket.into_raw_fd();
            let sock2 = unsafe { socket2::Socket::from_raw_fd(raw_fd) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_fd(sock2.into_raw_fd()) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::prelude::{FromRawSocket, IntoRawSocket};
            let raw_socket = socket.into_raw_socket();
            let sock2 = unsafe { socket2::Socket::from_raw_socket(raw_socket) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_socket(sock2.into_raw_socket()) };
        }
        if socket
            .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            .is_ok()
        {
            if let Ok(l) = socket.listen(DEFAULT_BACKLOG) {
                return Ok(l);
            }
        }
    }
    Ok(new_socket(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        true,
    )?
    .listen(DEFAULT_BACKLOG)?)
}

impl Unpin for DynTcpStream {}

impl AsyncRead for DynTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl AsyncWrite for DynTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl<R: AsyncRead + AsyncWrite + Unpin> TcpStreamTrait for R {}

impl Encrypt {
    pub fn new(key: Key) -> Self {
        Self(key, 0, 0, None)
    }

    /// Version 1: the initiator, the side that sent the sealed key, sends under one subkey and
    /// receives under the other; the responder the reverse.
    pub fn new_split(key: Key, is_initiator: bool, t: &KxTranscript) -> ResultType<Self> {
        let initiator = Self::derive_subkey(&key, KX_SPLIT_INITIATOR, t)?;
        let responder = Self::derive_subkey(&key, KX_SPLIT_RESPONDER, t)?;
        Ok(if is_initiator {
            Self(initiator, 0, 0, Some(responder))
        } else {
            Self(responder, 0, 0, Some(initiator))
        })
    }

    /// Version 2 (kx2.rs), whose keys are ready to use.
    pub fn new_pair(keys: crate::kx2::SessionKeys) -> Self {
        Self(keys.send, 0, 0, Some(keys.recv))
    }

    fn derive_subkey(key: &Key, direction: u8, t: &KxTranscript) -> ResultType<Key> {
        if t.initiator_pk.len() != box_::PUBLICKEYBYTES
            || t.responder_pk.len() != box_::PUBLICKEYBYTES
        {
            bail!("key exchange transcript has a public key of the wrong length");
        }
        let failed = |_| anyhow::anyhow!("key derivation failed");
        let mut h =
            generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
        for part in [
            KX_SPLIT_CONTEXT,
            &[direction],
            &t.advertised.to_le_bytes(),
            &t.picked.to_le_bytes(),
            t.initiator_pk,
            t.responder_pk,
        ] {
            h.update(part).map_err(failed)?;
        }
        let mut subkey = [0u8; secretbox::KEYBYTES];
        subkey.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
        Ok(Key(subkey))
    }

    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.len() <= 1 {
            return Ok(());
        }
        self.2 += 1;
        let nonce = FramedStream::get_nonce(self.2);
        match secretbox::open(bytes, &nonce, self.3.as_ref().unwrap_or(&self.0)) {
            Ok(res) => {
                bytes.clear();
                bytes.put_slice(&res);
                Ok(())
            }
            Err(()) => Err(Error::new(ErrorKind::Other, "decryption error")),
        }
    }

    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.1 += 1;
        let nonce = FramedStream::get_nonce(self.1);
        secretbox::seal(&data, &nonce, &self.0)
    }

    pub fn decode(
        symmetric_data: &[u8],
        their_pk_b: &[u8],
        our_sk_b: &box_::SecretKey,
    ) -> ResultType<Key> {
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            anyhow::bail!("Handshake failed: pk length {}", their_pk_b.len());
        }
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let mut pk_ = [0u8; box_::PUBLICKEYBYTES];
        pk_[..].copy_from_slice(their_pk_b);
        let their_pk_b = box_::PublicKey(pk_);
        let symmetric_key = box_::open(symmetric_data, &nonce, &their_pk_b, &our_sk_b)
            .map_err(|_| anyhow::anyhow!("Handshake failed: box decryption failure"))?;
        if symmetric_key.len() != secretbox::KEYBYTES {
            anyhow::bail!("Handshake failed: invalid secret key length from peer");
        }
        let mut key = [0u8; secretbox::KEYBYTES];
        key[..].copy_from_slice(&symmetric_key);
        Ok(Key(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::TryInto;

    #[tokio::test]
    async fn tcp_connect_keeps_the_connection_refused_error() {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let error = FramedStream::new(addr, None, 1_000).await.err().unwrap();
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(ErrorKind::ConnectionRefused)
        );
        assert!(error.to_string().contains(&addr.to_string()));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_connect_reports_each_attempt_for_two_resolved_addresses() {
        // Reserve an IPv4 port without listening. Use an IPv4 socket for both
        // attempts so the second can fail even on a host without IPv6 support.
        let reserved = TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addresses = [
            reserved.local_addr().unwrap(),
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0),
        ];
        let local = "127.0.0.1:0".parse().unwrap();
        let err =
            FramedStream::connect_to_addresses("dual-stack host", addresses, Some(local), 1_000)
                .await
                .err()
                .unwrap();
        let message = err.to_string();
        let attempts = err
            .downcast_ref::<TcpConnectError>()
            .expect("both failed addresses must be retained")
            .attempts();
        assert_eq!(attempts.len(), addresses.len());
        for (expected, (address, cause)) in addresses.iter().zip(attempts) {
            assert_eq!(address, expected);
            assert!(cause.downcast_ref::<io::Error>().is_some(), "{}", cause);
            assert!(
                message.contains(&format!("{address}: {cause}")),
                "{}",
                message
            );
        }
    }

    const INITIATOR_PK: [u8; 32] = [1u8; 32];
    const RESPONDER_PK: [u8; 32] = [2u8; 32];

    fn transcript(advertised: u32) -> KxTranscript<'static> {
        KxTranscript {
            initiator_pk: &INITIATOR_PK,
            responder_pk: &RESPONDER_PK,
            advertised,
            picked: KX_VERSION_LATEST,
        }
    }

    fn seal_and_open(a: &mut Encrypt, b: &mut Encrypt, msg: &[u8]) -> Vec<u8> {
        let sealed = a.enc(msg);
        let mut buf = BytesMut::from(&sealed[..]);
        b.dec(&mut buf).unwrap();
        assert_eq!(&buf[..], msg);
        sealed
    }

    #[test]
    fn test_v0_shares_one_key_across_directions() {
        let key = secretbox::gen_key();
        let (mut initiator, mut responder) = (Encrypt::new(key.clone()), Encrypt::new(key));
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_eq!(sent, back);
    }

    // Fixed bytes: the version 0 frame is what released peers send, and the subkeys are the ones
    // hbbs's own copy of this code pins, so a change here breaks the wire, not just this test.
    #[test]
    fn test_wire_vectors() {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{:02x}", b)).collect::<String>();
        let key = Key([0x11u8; 32]);
        assert_eq!(
            hex(&Encrypt::new(key.clone()).enc(b"hello")),
            "3b768f827fdcc4af555b9e42533be6611e2c333481"
        );
        let mut t = KxTranscript {
            initiator_pk: &[0x22u8; 32],
            responder_pk: &[0x33u8; 32],
            advertised: 1,
            picked: 1,
        };
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key.clone(), true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "c189ec6e1935c0751cfc85a0f075405cae507d7925bb19687caf56cbb54e0ecf"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "8a62648e9195cb10ea900c0a24d2a166c1e982347a2dc6833c3e756bf5715d36"
        );
        // With the two versions equal, swapping their order in the derivation would go unseen.
        t.advertised = 3;
        let Encrypt(send, _, _, recv) = Encrypt::new_split(key, true, &t).unwrap();
        assert_eq!(
            hex(&send.0),
            "25b0778ae600f9731c7fa457d1cc5d40071b0aa3d34c90b53e1d5344b0e7123a"
        );
        assert_eq!(
            hex(&recv.unwrap().0),
            "5bbde0ac6a708d4cd1ff807125d79cb6030bde62f7a66b6cc1a79e31bd657756"
        );
    }

    #[test]
    fn test_split_directions_use_different_keys() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut initiator = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut responder = Encrypt::new_split(key.clone(), false, &t).unwrap();
        let sent = seal_and_open(&mut initiator, &mut responder, b"hello");
        let back = seal_and_open(&mut responder, &mut initiator, b"hello");
        assert_ne!(sent, back);
        // Neither direction's key is the exchanged key itself, so a version 0 peer cannot be
        // paired with a split one by accident.
        let mut v0 = Encrypt::new(key);
        let mut buf = BytesMut::from(&sent[..]);
        assert!(v0.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_roles_must_differ() {
        let key = secretbox::gen_key();
        let t = transcript(KX_VERSION_LATEST);
        let mut a = Encrypt::new_split(key.clone(), true, &t).unwrap();
        let mut b = Encrypt::new_split(key, true, &t).unwrap();
        let sealed = a.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(b.dec(&mut buf).is_err());
    }

    #[test]
    fn test_kx_version_for_picks_the_highest_shared() {
        assert_eq!(kx_version_for(0), 0);
        assert_eq!(kx_version_for(1), 1);
        assert_eq!(kx_version_for(KX_VERSION_LATEST), KX_VERSION_LATEST);
        assert_eq!(kx_version_for(KX_VERSION_LATEST + 7), KX_VERSION_LATEST);
    }

    #[test]
    fn test_split_binds_the_transcript() {
        let key = secretbox::gen_key();
        // The two sides put different advertisements into the transcript.
        let mut initiator =
            Encrypt::new_split(key.clone(), true, &transcript(KX_VERSION_LATEST + 1)).unwrap();
        let mut responder = Encrypt::new_split(key, false, &transcript(KX_VERSION_LATEST)).unwrap();
        let sealed = initiator.enc(b"hello");
        let mut buf = BytesMut::from(&sealed[..]);
        assert!(responder.dec(&mut buf).is_err());
    }

    #[test]
    fn test_split_rejects_a_short_public_key() {
        let t = KxTranscript {
            initiator_pk: &[1u8; 31],
            responder_pk: &RESPONDER_PK,
            advertised: KX_VERSION_LATEST,
            picked: KX_VERSION_LATEST,
        };
        assert!(Encrypt::new_split(secretbox::gen_key(), true, &t).is_err());
    }

    // The vectors neodesk-server/crypto (Go) and the web viewer (TypeScript) test against too;
    // the copies are identical. Same key material in, same frames out, both directions.
    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("testdata/kx_vectors.json")).unwrap()
    }

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key_of(v: &serde_json::Value) -> Key {
        Key(unhex(v).try_into().unwrap())
    }

    fn hex_of(b: &[u8]) -> String {
        b.iter().map(|b| format!("{:02x}", b)).collect()
    }

    fn check_frames(sender: &mut Encrypt, receiver: &mut Encrypt, frames: &serde_json::Value) {
        for f in frames.as_array().unwrap() {
            let sealed = sender.enc(&unhex(&f["plain"]));
            assert_eq!(hex_of(&sealed), f["sealed"].as_str().unwrap());
            let mut buf = BytesMut::from(&sealed[..]);
            receiver.dec(&mut buf).unwrap();
            assert_eq!(hex_of(&buf), f["plain"].as_str().unwrap());
        }
    }

    fn split_pair(v: &serde_json::Value) -> (Encrypt, Encrypt) {
        let ipk = unhex(&v["initiator_pk"]);
        let rpk = unhex(&v["responder_pk"]);
        let t = KxTranscript {
            initiator_pk: &ipk,
            responder_pk: &rpk,
            advertised: v["advertised"].as_u64().unwrap() as u32,
            picked: v["picked"].as_u64().unwrap() as u32,
        };
        (
            Encrypt::new_split(key_of(&v["key"]), true, &t).unwrap(),
            Encrypt::new_split(key_of(&v["key"]), false, &t).unwrap(),
        )
    }

    #[test]
    fn test_shared_vectors_v0() {
        let v = &vectors()["v0"];
        let key = key_of(&v["key"]);
        let (mut a, mut b) = (Encrypt::new(key.clone()), Encrypt::new(key));
        check_frames(&mut a, &mut b, &v["initiator_frames"]);
        check_frames(&mut b, &mut a, &v["responder_frames"]);
    }

    #[test]
    fn test_shared_vectors_v1() {
        for v in vectors()["v1"].as_array().unwrap() {
            let (mut initiator, mut responder) = split_pair(v);
            assert_eq!(
                hex_of(&initiator.0 .0),
                v["initiator_key"].as_str().unwrap()
            );
            assert_eq!(
                hex_of(&initiator.3.as_ref().unwrap().0),
                v["responder_key"].as_str().unwrap()
            );
            check_frames(&mut initiator, &mut responder, &v["initiator_frames"]);
            check_frames(&mut responder, &mut initiator, &v["responder_frames"]);
        }
    }

    // A whole signal-server exchange at version 1, as neodesk-server sends it: the client side
    // of it, with the vector's fixed ephemeral key in place of a random one.
    #[test]
    fn test_shared_vectors_handshake() {
        use crate::rendezvous_proto::{rendezvous_message, KxParams, RendezvousMessage};
        use sodiumoxide::crypto::sign;
        let h = &vectors()["handshake"];
        let server = RendezvousMessage::parse_from_bytes(&unhex(&h["server_message"])).unwrap();
        let Some(rendezvous_message::Union::KeyExchange(ex)) = server.union else {
            panic!("expected the server's key exchange");
        };
        let sign_pk = sign::PublicKey(unhex(&h["server_sign_pk"]).try_into().unwrap());
        let their_pk = sign::verify(&ex.keys[0], &sign_pk).unwrap();
        assert_eq!(hex_of(&their_pk), h["server_sent_pk"].as_str().unwrap());
        assert_ne!(
            their_pk[31] & 0x80,
            0,
            "the server marks a key it signs params for"
        );
        let signed = sign::verify(&ex.signed_params, &sign_pk).unwrap();
        let params =
            KxParams::parse_from_bytes(signed.strip_prefix(KX_PARAMS_DOMAIN).unwrap()).unwrap();
        assert_eq!(params.pk[..], their_pk[..]);
        assert_eq!(params.version, ex.version);
        let picked = kx_version_for(ex.version);
        assert_eq!(picked as u64, h["picked"].as_u64().unwrap());

        let our_sk = box_::SecretKey(unhex(&h["client_ephemeral_sk"]).try_into().unwrap());
        let our_pk = box_pk_of_sk(&our_sk);
        assert_eq!(
            hex_of(&our_pk.0),
            h["client_ephemeral_pk"].as_str().unwrap()
        );
        let their = box_::PublicKey(their_pk.clone().try_into().unwrap());
        let sym = key_of(&h["symmetric_key"]);
        let sealed = box_::seal(&sym.0, &box_::Nonce([0u8; 24]), &their, &our_sk);
        let client = RendezvousMessage::parse_from_bytes(&unhex(&h["client_message"])).unwrap();
        let Some(rendezvous_message::Union::KeyExchange(reply)) = client.union else {
            panic!("expected the client's key exchange");
        };
        assert_eq!(reply.keys[0][..], our_pk.0[..]);
        assert_eq!(reply.keys[1][..], sealed[..]);
        assert_eq!(reply.version, picked);

        let t = KxTranscript {
            initiator_pk: &our_pk.0,
            responder_pk: &their_pk,
            advertised: ex.version,
            picked,
        };
        let mut client = Encrypt::new_split(sym.clone(), true, &t).unwrap();
        let mut server = Encrypt::new_split(sym, false, &t).unwrap();
        check_frames(&mut client, &mut server, &h["client_frames"]);
        check_frames(&mut server, &mut client, &h["server_frames"]);
    }

    fn box_pk_of_sk(sk: &box_::SecretKey) -> box_::PublicKey {
        use sodiumoxide::crypto::scalarmult;
        box_::PublicKey(scalarmult::scalarmult_base(&scalarmult::Scalar(sk.0)).0)
    }

    // No (key, nonce) pair that seals a frame one way seals a frame the other way at version 1;
    // at version 0 every pair does.
    #[test]
    fn test_directions_never_share_key_and_nonce() {
        let pairs = |key: &Key| -> std::collections::HashSet<Vec<u8>> {
            (1..=1000u64)
                .map(|seq| {
                    let mut p = key.0.to_vec();
                    p.extend_from_slice(&FramedStream::get_nonce(seq).0);
                    p
                })
                .collect()
        };
        let v = vectors();
        for s in v["v1"].as_array().unwrap() {
            let (initiator, responder) = split_pair(s);
            assert!(pairs(&initiator.0).is_disjoint(&pairs(&responder.0)));
            // Each side receives under what the other sends under.
            assert_eq!(initiator.3.as_ref().unwrap().0, responder.0 .0);
            assert_eq!(responder.3.as_ref().unwrap().0, initiator.0 .0);
        }
        let key = key_of(&v["v0"]["key"]);
        let (a, b) = (Encrypt::new(key.clone()), Encrypt::new(key));
        assert_eq!(pairs(&a.0), pairs(&b.0));
    }
}
