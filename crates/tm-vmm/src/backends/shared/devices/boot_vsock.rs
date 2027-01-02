//! One guest-initiated virtio-vsock stream, with an explicit post-readiness byte mode.

use std::collections::VecDeque;

use crate::BootProtocol;

use super::split_queue::{MAX_QUEUE, Queue};

const HOST_CID: u64 = 2;
const GUEST_CID: u64 = 3;
const HOST_PORT: u32 = 4050;
const HEADER: usize = 44;
/// Boot stream prefix: protocol magic, length, then the SHA-384 of the app.
const PREFIX: usize = 12 + 48;
const CHUNK: usize = 2048;
use crate::MAX_APPLICATION_BYTES as MAX_APP;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
const FAILED: u32 = 128;

const REQUEST: u16 = 1;
const RESPONSE: u16 = 2;
const RESET: u16 = 3;
const SHUTDOWN: u16 = 4;
const RW: u16 = 5;
const CREDIT_UPDATE: u16 = 6;
const CREDIT_REQUEST: u16 = 7;
const READY: &[u8; 8] = b"TMREADY2";
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
const SEED_MAGIC: &[u8; 8] = b"TMSEED01";
/// With its magic and time this fills a whole boot header, so a guest that does
/// not know the message refuses it at once instead of waiting for more.
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(in crate::backends) type Seed = [u8; 48];
const SEEDED: &[u8; 8] = b"TMSEEDED";
const BUILDER_PROBE_READY: &[u8; 8] = b"TMBLDOK2";
const BOOT_ACK: u8 = 0xac;
const MAILBOX_ACK: u8 = 0xad;
// Linux virtio-vsock can send up to 64 KiB in one packet. The receive window
// must hold at least one such packet, independent of any carrier framing.
const MAILBOX_WINDOW: usize = 64 * 1024;
const MAILBOX_PUMP_PACKETS: u16 = 8;
const SHUTDOWN_BOTH: u32 = 3;
const SHUTDOWN_SEND: u32 = 2;
const BUILDER_WIRE_MAX: usize = MAX_APP + 4096;

struct BuilderReply {
    bytes: Vec<u8>,
    limit: usize,
    ended: bool,
    advertised_forwarded: usize,
}

impl BuilderReply {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            ended: false,
            advertised_forwarded: 0,
        }
    }

    fn receive(&mut self, packet: &Packet<'_>) -> Result<bool, &'static str> {
        match packet.op {
            RW if !self.ended && packet.flags == 0 && !packet.data.is_empty() => {
                if packet.data.len() > self.receive_credit() {
                    return Err("builder reply exceeded its limit or receive credit");
                }
                self.bytes.extend_from_slice(packet.data);
                Ok(true)
            }
            SHUTDOWN
                if !self.ended
                    && packet.flags == SHUTDOWN_SEND
                    && packet.data.is_empty()
                    && !self.bytes.is_empty() =>
            {
                self.ended = true;
                Ok(false)
            }
            _ => Err("incomplete or unexpected builder result stream"),
        }
    }

    fn receive_credit(&self) -> usize {
        (self.limit - self.bytes.len())
            .min(MAILBOX_WINDOW - (self.bytes.len() - self.advertised_forwarded))
    }
}

#[derive(Debug)]
struct Packet<'a> {
    src: u64,
    dst: u64,
    port: u32,
    target: u32,
    typ: u16,
    op: u16,
    flags: u32,
    allocation: u32,
    forwarded: u32,
    data: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, &'static str> {
        let (header, data) = bytes
            .split_first_chunk::<HEADER>()
            .ok_or("short vsock header")?;
        let read = |offset: usize| {
            u32::from_le_bytes(header[offset..offset + 4].try_into().unwrap_or_default())
        };
        if read(24) as usize != data.len() {
            return Err("vsock payload length mismatch");
        }
        let (src, dst) = (
            u64::from_le_bytes(header[..8].try_into().unwrap_or_default()),
            u64::from_le_bytes(header[8..16].try_into().unwrap_or_default()),
        );
        Ok(Self {
            src,
            dst,
            port: read(16),
            target: read(20),
            typ: u16::from_le_bytes([header[28], header[29]]),
            op: u16::from_le_bytes([header[30], header[31]]),
            flags: read(32),
            allocation: read(36),
            forwarded: read(40),
            data,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.data.len());
        out.extend_from_slice(&self.src.to_le_bytes());
        out.extend_from_slice(&self.dst.to_le_bytes());
        out.extend_from_slice(&self.port.to_le_bytes());
        out.extend_from_slice(&self.target.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.typ.to_le_bytes());
        out.extend_from_slice(&self.op.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.allocation.to_le_bytes());
        out.extend_from_slice(&self.forwarded.to_le_bytes());
        out.extend_from_slice(self.data);
        out
    }
}

#[derive(Default)]
struct Link {
    protocol: BootProtocol,
    port: Option<u32>,
    respond: bool,
    credit_update: bool,
    allocation: u32,
    forwarded: u32,
    sent: u32,
    received: usize,
    /// Bytes of the seed message ahead of the app; 0 for a guest that booted.
    seed_len: usize,
    /// How much of its confirmation the guest has sent.
    confirmed: usize,
    acknowledge: bool,
    acknowledged: bool,
    mailbox: Option<Mailbox>,
    builder: Option<BuilderReply>,
}

struct Mailbox {
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    forwarded: u32,
    advertised_forwarded: u32,
    closed: bool,
    reply_reset: bool,
}

impl Mailbox {
    /// `received` counts the bytes the guest sent before the mailbox opened.
    fn new(received: u32) -> Self {
        Self {
            tx: VecDeque::with_capacity(MAILBOX_WINDOW),
            rx: VecDeque::with_capacity(MAILBOX_WINDOW),
            forwarded: received,
            advertised_forwarded: received,
            closed: false,
            reply_reset: false,
        }
    }

    fn queue_tx(&mut self, bytes: &[u8]) -> Result<usize, &'static str> {
        if self.closed {
            return Err("mailbox peer has closed");
        }
        let count = bytes.len().min(MAILBOX_WINDOW - self.tx.len());
        self.tx.extend(&bytes[..count]);
        Ok(count)
    }

    fn read_rx(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.rx.len());
        for (out, byte) in out.iter_mut().zip(self.rx.drain(..count)) {
            *out = byte;
        }
        self.forwarded = self.forwarded.wrapping_add(count as u32);
        count
    }

    fn receive_credit(&self) -> usize {
        let unadvertised = self.forwarded.wrapping_sub(self.advertised_forwarded) as usize;
        MAILBOX_WINDOW - self.rx.len() - unadvertised
    }

    fn receive(&mut self, packet: &Packet<'_>, acknowledged: bool) -> Result<(), &'static str> {
        match packet.op {
            RW if !self.closed && acknowledged && packet.flags == 0 => {
                if packet.data.len() > self.receive_credit() {
                    return Err("mailbox peer exceeded receive credit");
                }
                self.rx.extend(packet.data);
            }
            SHUTDOWN if packet.data.is_empty() && packet.flags == SHUTDOWN_BOTH => {
                self.closed = true;
                self.reply_reset = true;
            }
            RESET if packet.data.is_empty() && packet.flags == 0 => {
                self.closed = true;
                self.reply_reset = false;
            }
            _ => return Err("unexpected vsock operation on the mailbox stream"),
        }
        Ok(())
    }
}

impl Link {
    fn begin_mailbox(&mut self) -> Result<(), &'static str> {
        if self.protocol != BootProtocol::Mailbox
            || self.received != READY.len()
            || self.acknowledge
            || self.mailbox.is_some()
        {
            return Err("mailbox requires unacknowledged boot readiness");
        }
        self.acknowledge = true;
        self.mailbox = Some(Mailbox::new((self.confirmed + self.received) as u32));
        Ok(())
    }

    fn receive(&mut self, packet: Packet<'_>, boot_len: usize) -> Result<(), &'static str> {
        if packet.src != GUEST_CID
            || packet.dst != HOST_CID
            || packet.target != HOST_PORT
            || packet.typ != 1
            || packet.port == 0
        {
            return Err("vsock packet does not address the admitted boot stream");
        }
        if packet.forwarded.wrapping_sub(self.forwarded) > self.sent.wrapping_sub(self.forwarded) {
            return Err("invalid vsock credit advance");
        }
        if self.port.is_none()
            && packet.op == REQUEST
            && packet.data.is_empty()
            && packet.flags == 0
        {
            self.port = Some(packet.port);
            self.respond = true;
        } else if self.port != Some(packet.port) {
            return Err("a second vsock stream is not supported");
        } else {
            let awaits_seed = self.awaits_seed();
            match (packet.op, &mut self.mailbox) {
                (CREDIT_REQUEST, _) if packet.data.is_empty() && packet.flags == 0 => {
                    self.credit_update = true
                }
                (CREDIT_UPDATE, _) if packet.data.is_empty() && packet.flags == 0 => {}
                (_, Some(mailbox)) => mailbox.receive(&packet, self.acknowledged)?,
                (_, None)
                    if let Some(builder) = &mut self.builder
                        && self.sent as usize >= boot_len =>
                {
                    if self.acknowledged
                        && matches!(packet.op, SHUTDOWN | RESET)
                        && packet.data.is_empty()
                    {
                        // Closing the acknowledged stream does not prove teardown.
                    } else {
                        self.credit_update |= builder.receive(&packet)?;
                    }
                }
                (RW, None)
                    if packet.flags == 0 && awaits_seed && self.sent as usize >= self.seed_len =>
                {
                    let end = self.confirmed + packet.data.len();
                    if SEEDED.get(self.confirmed..end) != Some(packet.data) {
                        return Err("guest did not confirm its new random state");
                    }
                    self.confirmed = end;
                }
                (RW, None) if packet.flags == 0 && self.sent as usize >= boot_len => {
                    let end = self.received + packet.data.len();
                    let expected = match self.protocol {
                        BootProtocol::Mailbox => READY,
                        BootProtocol::BuilderProbe => BUILDER_PROBE_READY,
                        BootProtocol::BuilderJob => return Err("missing builder result stream"),
                    };
                    if end > expected.len() || expected[self.received..end] != *packet.data {
                        return Err("invalid boot readiness message");
                    }
                    self.received = end;
                }
                (SHUTDOWN | RESET, None) if packet.data.is_empty() => {
                    if !self.acknowledged {
                        return Err(
                            "guest closed the boot stream before readiness was acknowledged",
                        );
                    }
                }
                _ => return Err("unexpected vsock operation on the boot stream"),
            }
        }
        self.allocation = packet.allocation;
        self.forwarded = packet.forwarded;
        Ok(())
    }

    fn available_credit(&self) -> usize {
        self.allocation
            .saturating_sub(self.sent.wrapping_sub(self.forwarded)) as usize
    }

    fn awaits_seed(&self) -> bool {
        self.seed_len != 0 && self.confirmed < SEEDED.len()
    }

    /// How much of the stream the guest may have now: not the app, until it reseeds.
    fn sendable(&self, boot_len: usize) -> usize {
        if self.awaits_seed() {
            self.seed_len
        } else {
            boot_len
        }
    }

    fn has_packet(&self, boot_len: usize) -> bool {
        if let Some(mailbox) = &self.mailbox {
            return mailbox.reply_reset
                || (!mailbox.closed
                    && (self.credit_update
                        || (self.available_credit() > 0
                            && (!self.acknowledged || !mailbox.tx.is_empty()))));
        }
        self.respond
            || self.credit_update
            || (self.port.is_some()
                && self.available_credit() > 0
                && ((self.sent as usize) < self.sendable(boot_len)
                    || (self.acknowledge && !self.acknowledged)))
    }

    fn next_packet(
        &mut self,
        prefix: &[u8],
        app: &[u8],
        capacity: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let port = self.port.ok_or("vsock boot stream is not connected")?;
        let mut bytes = [0u8; CHUNK];
        let mut len = 0;
        let mut credit = self.available_credit().min(CHUNK);
        if self.mailbox.is_some() {
            credit = credit.min(
                capacity
                    .checked_sub(HEADER)
                    .ok_or("virtqueue buffer too short for vsock header")?,
            );
        }
        let op = if let Some(mailbox) = &mut self.mailbox {
            if std::mem::take(&mut mailbox.reply_reset) {
                RESET
            } else if std::mem::take(&mut self.credit_update) {
                CREDIT_UPDATE
            } else if credit == 0 {
                return Err("virtqueue buffer too short for mailbox data");
            } else {
                if !self.acknowledged {
                    bytes[0] = MAILBOX_ACK;
                    len = 1;
                    self.acknowledged = true;
                } else {
                    len = mailbox.tx.len().min(credit);
                    for (out, byte) in bytes.iter_mut().zip(mailbox.tx.drain(..len)) {
                        *out = byte;
                    }
                }
                RW
            }
        } else if std::mem::take(&mut self.respond) {
            RESPONSE
        } else if std::mem::take(&mut self.credit_update) {
            CREDIT_UPDATE
        } else {
            let total = self.sendable(prefix.len() + app.len());
            let sent = self.sent as usize;
            if sent < total {
                len = (total - sent).min(credit);
                let prefix_len = prefix.len().saturating_sub(sent).min(len);
                if prefix_len != 0 {
                    bytes[..prefix_len].copy_from_slice(&prefix[sent..sent + prefix_len]);
                }
                let offset = (sent + prefix_len).saturating_sub(prefix.len());
                bytes[prefix_len..len].copy_from_slice(&app[offset..offset + len - prefix_len]);
            } else if self.acknowledge && !self.acknowledged && credit > 0 {
                bytes[0] = BOOT_ACK;
                len = 1;
                self.acknowledged = true;
            }
            if len == 0 {
                return Err("no boot bytes available for vsock credit");
            }
            RW
        };
        self.sent = self.sent.wrapping_add(len as u32);
        let (allocation, forwarded) = self.mailbox.as_mut().map_or(
            (READY.len() as u32, (self.confirmed + self.received) as u32),
            |mailbox| {
                mailbox.advertised_forwarded = mailbox.forwarded;
                (MAILBOX_WINDOW as u32, mailbox.forwarded)
            },
        );
        let (allocation, forwarded) = if let Some(builder) = &mut self.builder {
            builder.advertised_forwarded = builder.bytes.len();
            (builder.receive_credit() as u32, builder.bytes.len() as u32)
        } else {
            (allocation, forwarded)
        };
        Ok(Packet {
            src: HOST_CID,
            dst: GUEST_CID,
            port: HOST_PORT,
            target: port,
            typ: 1,
            op,
            flags: 0,
            allocation,
            forwarded,
            data: &bytes[..len],
        }
        .encode())
    }
}

/// Seven words for the device, seven for each of its three queues, then the
/// stream: all zeros for a guest that has not opened one.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) const SAVED_WORDS: usize = STREAM_WORD + 10;
/// Where the stream's words begin. The first is its port, never 0 if there is one.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(in crate::backends) const STREAM_WORD: usize = 28;

pub(in crate::backends) struct BootVsock<'a> {
    app: &'a [u8],
    prefix: Vec<u8>,
    queues: [Queue; 3],
    queue: u32,
    device_page: u32,
    driver_page: u32,
    features: [u32; 2],
    status: u32,
    interrupt: bool,
    link: Link,
}

impl<'a> BootVsock<'a> {
    pub(in crate::backends) fn new(
        protocol: BootProtocol,
        app: &'a [u8],
        digest: &[u8; 48],
    ) -> Result<Self, &'static str> {
        if app.is_empty()
            || app.len()
                > if protocol == BootProtocol::BuilderJob {
                    BUILDER_WIRE_MAX
                } else {
                    MAX_APP
                }
        {
            return Err("application does not fit the boot stream");
        }
        let mut prefix = vec![0; PREFIX];
        prefix[..8].copy_from_slice(match protocol {
            BootProtocol::Mailbox => b"TMBOOT02",
            BootProtocol::BuilderProbe => b"TMBLDP02",
            BootProtocol::BuilderJob => b"TMBLDJ02",
        });
        prefix[8..12].copy_from_slice(&(app.len() as u32).to_be_bytes());
        prefix[12..].copy_from_slice(digest);
        Ok(Self {
            app,
            prefix,
            queues: Default::default(),
            queue: 0,
            device_page: 0,
            driver_page: 0,
            features: [0; 2],
            status: 0,
            interrupt: false,
            link: Link {
                protocol,
                ..Link::default()
            },
        })
    }

    pub(in crate::backends) fn builder_job(
        request: &'a [u8],
        digest: &[u8; 48],
        result_limit: usize,
    ) -> Result<Self, &'static str> {
        if result_limit == 0 || result_limit > BUILDER_WIRE_MAX {
            return Err("invalid builder response limit");
        }
        let mut device = Self::new(BootProtocol::BuilderJob, request, digest)?;
        device.link.builder = Some(BuilderReply::new(result_limit));
        Ok(device)
    }

    pub(in crate::backends) fn builder_result(&self) -> Option<&[u8]> {
        self.link
            .builder
            .as_ref()
            .filter(|result| result.ended)
            .map(|result| result.bytes.as_slice())
    }

    pub(in crate::backends) fn ready(&self) -> bool {
        if self.link.protocol == BootProtocol::BuilderJob {
            self.builder_result().is_some()
        } else {
            self.link.received == READY.len()
        }
    }

    /// What the guest has configured, and its stream if that is an open mailbox
    /// with nothing on its way in either direction.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::backends) fn save(&self) -> Result<[u64; SAVED_WORDS], &'static str> {
        let idle = |mailbox: &Mailbox| {
            self.link.acknowledged
                && !mailbox.closed
                && !mailbox.reply_reset
                && mailbox.tx.is_empty()
                && mailbox.rx.is_empty()
        };
        let stream = match (self.link.port, &self.link.mailbox) {
            (None, None) if self.link.sent == 0 => None,
            (Some(port), Some(mailbox)) if idle(mailbox) => Some((port, mailbox)),
            _ => return Err("cannot save a busy or unready stream"),
        };
        let mut words = [0; SAVED_WORDS];
        words[..7].copy_from_slice(
            &[
                self.queue,
                self.device_page,
                self.driver_page,
                self.features[0],
                self.features[1],
                self.status,
                u32::from(self.interrupt),
            ]
            .map(u64::from),
        );
        for (queue, words) in self
            .queues
            .iter()
            .zip(words[7..STREAM_WORD].as_chunks_mut().0)
        {
            *words = queue.save();
        }
        if let Some((port, mailbox)) = stream {
            let link = &self.link;
            words[STREAM_WORD..].copy_from_slice(&[
                port.into(),
                link.sent.into(),
                link.forwarded.into(),
                link.allocation.into(),
                link.received as u64,
                link.confirmed as u64,
                link.seed_len as u64,
                mailbox.forwarded.into(),
                mailbox.advertised_forwarded.into(),
                link.credit_update.into(),
            ]);
        }
        Ok(words)
    }

    /// Take over the configuration of a saved device; `self` keeps its own app.
    /// A guest saved before it had a stream gets that app only after it confirms
    /// `seed` and the time `now`, in nanoseconds since 1970: every restore of one
    /// snapshot begins alike. One saved with a stream has its app already, and
    /// its caller seeds it over that stream.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(in crate::backends) fn restore(
        &mut self,
        words: &[u64; SAVED_WORDS],
        ram: &[u8],
        base: u64,
        seed: &Seed,
        now: u64,
    ) -> Result<(), &'static str> {
        let word = |index: usize| u32::try_from(words[index]).map_err(|_| "invalid saved device");
        if words[STREAM_WORD] == 0 {
            self.seed_first(seed, now);
        } else {
            let stream = |index: usize| word(STREAM_WORD + index);
            self.link.port = Some(stream(0)?);
            self.link.sent = stream(1)?;
            self.link.forwarded = stream(2)?;
            self.link.allocation = stream(3)?;
            self.link.received = stream(4)? as usize;
            self.link.confirmed = stream(5)? as usize;
            self.link.seed_len = stream(6)? as usize;
            self.link.acknowledge = true;
            self.link.acknowledged = true;
            let mut mailbox = Mailbox::new(stream(7)?);
            mailbox.advertised_forwarded = stream(8)?;
            self.link.mailbox = Some(mailbox);
            self.link.credit_update = stream(9)? != 0;
        }
        self.queue = word(0)?;
        self.device_page = word(1)?;
        self.driver_page = word(2)?;
        self.features = [word(3)?, word(4)?];
        self.status = word(5)?;
        self.interrupt = word(6)? != 0;
        let queues = words[7..STREAM_WORD].as_chunks().0;
        for (queue, words) in self.queues.iter_mut().zip(queues) {
            queue.restore(words, ram, base)?;
        }
        Ok(())
    }

    #[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
    fn seed_first(&mut self, seed: &Seed, now: u64) {
        let message = [&SEED_MAGIC[..], seed, &now.to_be_bytes()].concat();
        self.link.seed_len = message.len();
        self.prefix.splice(..0, message);
    }

    pub(in crate::backends) fn begin_mailbox(&mut self) -> Result<(), &'static str> {
        self.link.begin_mailbox()
    }

    pub(in crate::backends) fn queue_mailbox_tx(
        &mut self,
        bytes: &[u8],
    ) -> Result<usize, &'static str> {
        self.link
            .mailbox
            .as_mut()
            .ok_or("mailbox has not begun")?
            .queue_tx(bytes)
    }

    pub(in crate::backends) fn read_mailbox_rx(
        &mut self,
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let mailbox = self.link.mailbox.as_mut().ok_or("mailbox has not begun")?;
        let count = mailbox.read_rx(out);
        self.link.credit_update |= count != 0;
        Ok(count)
    }

    pub(in crate::backends) fn mailbox_has_input(&self) -> bool {
        self.link
            .mailbox
            .as_ref()
            .is_some_and(|mailbox| !mailbox.rx.is_empty())
    }

    pub(in crate::backends) fn mailbox_closed(&self) -> bool {
        self.link
            .mailbox
            .as_ref()
            .is_some_and(|mailbox| mailbox.closed)
    }

    pub(in crate::backends) fn begin_shutdown(
        &mut self,
        ram: &mut [u8],
        base: u64,
    ) -> Result<(), &'static str> {
        if !self.ready() || self.link.protocol == BootProtocol::Mailbox {
            return Err("cannot acknowledge an unready guest");
        }
        self.link.acknowledge = true;
        self.pump(ram, base)
    }

    pub(in crate::backends) fn interrupt(&self) -> bool {
        self.interrupt
    }

    pub(in crate::backends) fn read(&self, offset: u64) -> u32 {
        let queue = self.queues.get(self.queue as usize);
        match offset {
            0x000 => 0x7472_6976,
            0x004 => 2,
            0x008 => 19,
            0x00c => 0x544d,
            0x010 => u32::from(self.device_page == 1), // VIRTIO_F_VERSION_1
            0x034 => queue.map_or(0, |_| u32::from(MAX_QUEUE)),
            0x044 => queue.map_or(0, |q| u32::from(q.ready)),
            0x060 => u32::from(self.interrupt),
            0x070 => self.status,
            0x100 => GUEST_CID as u32,
            _ => 0, // stable config generation and reserved registers
        }
    }

    pub(in crate::backends) fn write(
        &mut self,
        offset: u64,
        value: u32,
        ram: &mut [u8],
        base: u64,
    ) -> Result<(), &'static str> {
        match offset {
            0x014 => self.device_page = value,
            0x020 => {
                if self.status & FEATURES_OK != 0 {
                    return Err("virtio features changed after negotiation");
                }
                if let Some(page) = self.features.get_mut(self.driver_page as usize) {
                    *page = value;
                } else if value != 0 {
                    return Err("invalid virtio feature page");
                }
            }
            0x024 => self.driver_page = value,
            0x030 => self.queue = value,
            0x050 if value <= 2 => self.pump(ram, base)?,
            0x064 => self.interrupt &= value & 1 == 0,
            0x070 => {
                if value == 0 {
                    if self.link.mailbox.is_some() {
                        return Err("guest reset virtio during the mailbox session");
                    }
                    if let Some(builder) = &self.link.builder
                        && self.link.port.is_some()
                    {
                        if !self.link.acknowledged || !builder.ended {
                            return Err("guest reset an active builder exchange");
                        }
                        // Linux resets the device during orderly power-off.
                        // Stop serving queues without opening another job.
                    } else {
                        self.queue = 0;
                        self.device_page = 0;
                        self.driver_page = 0;
                        self.features = [0; 2];
                        self.link = Link {
                            protocol: self.link.protocol,
                            seed_len: self.link.seed_len,
                            builder: self
                                .link
                                .builder
                                .as_ref()
                                .map(|builder| BuilderReply::new(builder.limit)),
                            ..Link::default()
                        };
                    }
                    self.status = 0;
                    self.interrupt = false;
                    self.queues = Default::default();
                } else {
                    if value & FAILED != 0 || value & self.status != self.status {
                        return Err("guest rejected or cleared virtio device status");
                    }
                    self.status = if value & FEATURES_OK != 0 && self.features != [0, 1] {
                        value & !FEATURES_OK
                    } else {
                        value
                    };
                    if self.status & DRIVER_OK != 0
                        && (self.status & 0xf != 0xf
                            || !self.queues.iter().all(|queue| queue.ready))
                    {
                        return Err("virtio driver started before configuring the three queues");
                    }
                }
            }
            0x038 | 0x044 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0a0 | 0x0a4 => {
                let queue = self
                    .queues
                    .get_mut(self.queue as usize)
                    .ok_or("invalid virtqueue index")?;
                if queue.ready && offset != 0x044 {
                    return Err("guest modified a ready virtqueue");
                }
                match offset {
                    0x038 => queue.size = u16::try_from(value).map_err(|_| "invalid queue size")?,
                    0x044 if value == 1 && !queue.ready => queue.activate(ram, base)?,
                    0x044 if value == 0 && self.status & DRIVER_OK == 0 => {
                        *queue = Queue::default()
                    }
                    0x080 | 0x084 => set_address(&mut queue.desc, offset & 4 != 0, value),
                    0x090 | 0x094 => set_address(&mut queue.avail, offset & 4 != 0, value),
                    0x0a0 | 0x0a4 => set_address(&mut queue.used, offset & 4 != 0, value),
                    _ => return Err("invalid virtqueue readiness change"),
                }
            }
            _ => return Err("unexpected virtio-MMIO write"),
        }
        Ok(())
    }

    pub(in crate::backends) fn pump(
        &mut self,
        ram: &mut [u8],
        base: u64,
    ) -> Result<(), &'static str> {
        if self.status & DRIVER_OK == 0 {
            return Ok(());
        }
        let boot_len = self.prefix.len() + self.app.len();
        let budget = if self.link.mailbox.is_some() {
            MAILBOX_PUMP_PACKETS
        } else {
            MAX_QUEUE
        };
        for _ in 0..budget {
            let Some(chain) = self.queues[1].pop(ram, base, false)? else {
                break;
            };
            let limit = self.link.mailbox.as_ref().map_or_else(
                || {
                    self.link
                        .builder
                        .as_ref()
                        .map_or(READY.len(), BuilderReply::receive_credit)
                },
                Mailbox::receive_credit,
            );
            let packet = chain.read(ram, HEADER + limit)?;
            self.link.receive(Packet::parse(&packet)?, boot_len)?;
            self.interrupt |= self.queues[1].complete(ram, base, chain, 0)?;
        }
        for _ in 0..budget {
            if !self.link.has_packet(boot_len) {
                break;
            }
            let Some(chain) = self.queues[0].pop(ram, base, true)? else {
                break;
            };
            let packet = self.link.next_packet(&self.prefix, self.app, chain.len())?;
            chain.write(ram, &packet)?;
            self.interrupt |= self.queues[0].complete(ram, base, chain, packet.len() as u32)?;
        }
        Ok(())
    }
}

fn set_address(address: &mut u64, high: bool, value: u32) {
    let shift = if high { 32 } else { 0 };
    *address = (*address & !(u64::from(u32::MAX) << shift)) | (u64::from(value) << shift);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(op: u16, forwarded: u32, data: &[u8]) -> Packet<'_> {
        Packet {
            src: GUEST_CID,
            dst: HOST_CID,
            port: 7777,
            target: HOST_PORT,
            typ: 1,
            op,
            flags: 0,
            allocation: 5,
            forwarded,
            data,
        }
    }

    #[test]
    fn a_restored_guest_gets_no_app_before_it_confirms_its_seed() -> Result<(), &'static str> {
        let from_guest = |op, forwarded, data| Packet {
            allocation: 4096,
            ..packet(op, forwarded, data)
        };
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app-data", &[7; 48])?;
        device.seed_first(&[9; 48], 0x0102);
        let size = device.prefix.len() + device.app.len();
        let link = &mut device.link;
        link.receive(from_guest(REQUEST, 0, b""), size)?;
        link.next_packet(&device.prefix, device.app, usize::MAX)?;

        let sent = link.next_packet(&device.prefix, device.app, usize::MAX)?;
        let seed = [&b"TMSEED01"[..], &[9; 48], &[0, 0, 0, 0, 0, 0, 1, 2]].concat();
        assert_eq!(Packet::parse(&sent)?.data, seed);
        let seed_len = seed.len() as u32;
        assert!(!link.has_packet(size), "the app must wait");
        assert!(
            link.next_packet(&device.prefix, device.app, usize::MAX)
                .is_err()
        );
        assert_eq!(
            link.receive(from_guest(RW, seed_len, b"TMREADY2"), size),
            Err("guest did not confirm its new random state")
        );

        link.receive(from_guest(RW, seed_len, b"TMSEE"), size)?;
        assert!(!link.has_packet(size), "half a confirmation is none");
        link.receive(from_guest(RW, seed_len, b"DED"), size)?;
        let sent = link.next_packet(&device.prefix, device.app, usize::MAX)?;
        let sent = Packet::parse(&sent)?;
        assert_eq!(sent.forwarded, 8, "the guest gets its credit back");
        assert_eq!(&sent.data[..8], b"TMBOOT02");
        assert!(sent.data.ends_with(b"app-data"));
        link.receive(from_guest(RW, size as u32, READY), size)?;
        assert!(device.ready());
        Ok(())
    }

    #[test]
    fn boot_bytes_obey_peer_credit_and_ready_is_fragmentable() -> Result<(), &'static str> {
        let mut link = Link::default();
        let prefix = b"prefix";
        let app = b"app-data";
        let size = prefix.len() + app.len();
        link.receive(packet(REQUEST, 0, b""), size)?;
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.op,
            RESPONSE
        );
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.data,
            b"prefi"
        );
        assert!(!link.has_packet(size));
        assert!(link.receive(packet(CREDIT_UPDATE, 6, b""), size).is_err());
        assert!(link.receive(packet(RW, 5, READY), size).is_err());
        link.receive(packet(CREDIT_REQUEST, 5, b""), size)?;
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.op,
            CREDIT_UPDATE
        );
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.data,
            b"xapp-"
        );
        link.receive(packet(CREDIT_UPDATE, 10, b""), size)?;
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.data,
            b"data"
        );
        link.receive(packet(RW, 14, b"TMREA"), size)?;
        assert_eq!(link.received, 5);
        assert!(link.receive(packet(RW, 14, b"NO!"), size).is_err());
        link.receive(packet(RW, 14, b"DY2"), size)?;
        assert_eq!(link.received, READY.len());
        assert!(!link.has_packet(size));
        link.begin_mailbox()?;
        assert_eq!(
            Packet::parse(&link.next_packet(prefix, app, usize::MAX)?)?.data,
            [MAILBOX_ACK]
        );
        assert!(link.acknowledged);
        Ok(())
    }

    #[test]
    fn refuses_wrong_tuple_and_malformed_payload() {
        let mut link = Link::default();
        let mut other = packet(REQUEST, 0, b"");
        other.target += 1;
        assert!(link.receive(other, 5).is_err());
        assert!(link.receive(packet(REQUEST, 0, b"oops"), 5).is_err());
        let mut bytes = packet(RW, 0, b"ab").encode();
        bytes[24] = 1;
        assert!(Packet::parse(&bytes).is_err());
        assert!(Packet::parse(&bytes[..HEADER - 1]).is_err());
    }

    #[test]
    fn builder_probe_accepts_only_its_own_result() -> Result<(), &'static str> {
        let mut device = BootVsock::new(BootProtocol::BuilderProbe, b"nix-version", &[0; 48])?;
        assert_eq!(&device.prefix[..8], b"TMBLDP02");
        let size = device.prefix.len() + device.app.len();
        let mut request = packet(REQUEST, 0, b"");
        request.allocation = 256;
        device.link.receive(request, size)?;
        let _ = device
            .link
            .next_packet(&device.prefix, device.app, usize::MAX)?;
        let _ = device
            .link
            .next_packet(&device.prefix, device.app, usize::MAX)?;
        for wrong in [b"TMREADY1", READY] {
            assert!(
                device
                    .link
                    .receive(packet(RW, size as u32, wrong), size)
                    .is_err()
            );
            assert!(!device.ready());
        }
        device
            .link
            .receive(packet(RW, size as u32, &BUILDER_PROBE_READY[..4]), size)?;
        assert!(!device.ready());
        device
            .link
            .receive(packet(RW, size as u32, &BUILDER_PROBE_READY[4..]), size)?;
        assert!(device.ready());
        assert!(device.begin_mailbox().is_err());
        Ok(())
    }

    #[test]
    fn builder_result_is_bounded_and_requires_send_eof() -> Result<(), &'static str> {
        assert!(BootVsock::builder_job(b"request", &[0; 48], 0).is_err());
        assert!(BootVsock::builder_job(b"request", &[0; 48], BUILDER_WIRE_MAX + 1).is_err());
        let mut device = BootVsock::builder_job(b"request", &[0; 48], 3)?;
        assert_eq!(&device.prefix[..8], b"TMBLDJ02");
        let size = device.prefix.len() + device.app.len();
        device.link.receive(packet(REQUEST, 0, b""), size)?;
        assert!(
            device
                .link
                .receive(packet(RW, 0, b"too early"), size)
                .is_err()
        );
        device.link.sent = size as u32;
        let mut eof = packet(SHUTDOWN, size as u32, b"");
        eof.flags = SHUTDOWN_SEND;
        assert!(device.link.receive(eof, size).is_err());
        device.link.receive(packet(RW, size as u32, b"ab"), size)?;
        assert!(device.builder_result().is_none());
        assert!(
            device
                .link
                .receive(packet(RW, size as u32, b"cd"), size)
                .is_err()
        );
        device.link.receive(packet(RW, size as u32, b"c"), size)?;
        assert!(!device.ready());
        let mut eof = packet(SHUTDOWN, size as u32, b"");
        eof.flags = SHUTDOWN_SEND;
        device.link.receive(eof, size)?;
        assert_eq!(device.builder_result(), Some(b"abc".as_slice()));
        assert!(
            device.write(0x70, 0, &mut [], 0).is_err(),
            "not yet acknowledged"
        );
        assert!(
            device
                .link
                .receive(packet(RW, size as u32, b"extra"), size)
                .is_err()
        );
        device.link.acknowledged = true;
        device.write(0x70, 0, &mut [], 0)?;
        assert_eq!(device.read(0x70), 0);
        assert_eq!(device.builder_result(), Some(b"abc".as_slice()));
        Ok(())
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn a_device_is_saved_with_no_stream_or_an_idle_one_and_damage_is_refused()
    -> Result<(), &'static str> {
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48])?;
        let saved = device.save()?;
        device.restore(&saved, &[], 0, &[1; 48], 1)?;
        assert_eq!(device.save()?, saved);
        // A device register, then the size of the first queue.
        for (at, refusal) in [(0, "invalid saved device"), (7, "invalid saved virtqueue")] {
            let mut damaged = saved;
            damaged[at] = u64::MAX;
            let restored = device.restore(&damaged, &[], 0, &[1; 48], 1);
            assert_eq!(restored, Err(refusal));
        }
        let busy = Err("cannot save a busy or unready stream");
        let mut open = mailbox_ready()?;
        assert_eq!(open.save(), busy, "the acknowledgement is not sent yet");
        open.link.next_packet(&open.prefix, open.app, usize::MAX)?;
        let idle = open.save()?;
        // The copy keeps the stream, and seeds its guest over it instead.
        let mut copy = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48])?;
        copy.restore(&idle, &[], 0, &[1; 48], 1)?;
        assert_eq!(copy.save()?, idle);
        assert_eq!(copy.link.seed_len, 0);
        assert_eq!(copy.queue_mailbox_tx(b"x")?, 1);
        assert_eq!(copy.save(), busy, "a byte is waiting to go");
        Ok(())
    }

    #[test]
    fn a_guest_that_leaves_before_acknowledging_readiness_is_refused() -> Result<(), &'static str> {
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48])?;
        let boot_len = device.prefix.len() + device.app.len();
        let mut request = packet(REQUEST, 0, b"");
        request.allocation = boot_len as u32;
        device.link.receive(request, boot_len)?;
        assert_eq!(
            device.link.receive(packet(SHUTDOWN, 0, b""), boot_len),
            Err("guest closed the boot stream before readiness was acknowledged")
        );
        Ok(())
    }

    fn mailbox_ready() -> Result<BootVsock<'static>, &'static str> {
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48])?;
        assert_eq!(&device.prefix[..8], b"TMBOOT02");
        assert!(device.begin_mailbox().is_err());
        assert!(device.queue_mailbox_tx(b"premature").is_err());
        let boot_len = device.prefix.len() + device.app.len();
        let mut request = packet(REQUEST, 0, b"");
        request.allocation = boot_len as u32;
        device.link.receive(request, boot_len)?;
        assert_eq!(
            Packet::parse(
                &device
                    .link
                    .next_packet(&device.prefix, device.app, usize::MAX)?
            )?
            .op,
            RESPONSE
        );
        assert_eq!(
            Packet::parse(
                &device
                    .link
                    .next_packet(&device.prefix, device.app, usize::MAX)?
            )?
            .data
            .len(),
            boot_len
        );
        assert!(
            device
                .link
                .receive(packet(RW, boot_len as u32, b"TMREADY1"), boot_len)
                .is_err()
        );
        device
            .link
            .receive(packet(RW, boot_len as u32, READY), boot_len)?;
        assert!(device.begin_shutdown(&mut [], 0).is_err());
        assert!(!device.link.has_packet(boot_len));
        assert!(
            device
                .link
                .receive(packet(RW, boot_len as u32, b"extra"), boot_len)
                .is_err()
        );
        device.begin_mailbox()?;
        assert!(device.begin_mailbox().is_err());
        Ok(device)
    }

    #[test]
    fn mailbox_ack_then_bounded_tx_obeys_peer_credit_and_descriptor_lengths()
    -> Result<(), &'static str> {
        let mut device = mailbox_ready()?;
        let boot_len = device.prefix.len() + device.app.len();
        let mut tx = vec![b'x'; MAILBOX_WINDOW + 1];
        tx[..6].copy_from_slice(b"abcdef");
        assert_eq!(device.queue_mailbox_tx(&tx)?, MAILBOX_WINDOW);
        assert_eq!(device.queue_mailbox_tx(b"full")?, 0);
        let link = &mut device.link;
        assert!(
            link.receive(packet(RW, boot_len as u32, b"early"), boot_len)
                .is_err()
        );
        assert!(link.next_packet(b"", b"", HEADER - 1).is_err());
        assert!(link.next_packet(b"", b"", HEADER).is_err());
        let ack = link.next_packet(b"", b"", HEADER + 1)?;
        let ack = Packet::parse(&ack)?;
        assert_eq!(ack.data, [0xad]);
        assert_eq!(ack.allocation as usize, MAILBOX_WINDOW);
        assert_eq!(ack.forwarded, READY.len() as u32);
        assert_eq!(
            Packet::parse(&link.next_packet(b"", b"", HEADER + 3)?)?.data,
            b"abc"
        );
        assert_eq!(
            Packet::parse(&link.next_packet(b"", b"", HEADER + CHUNK)?)?.data,
            b"d"
        );
        assert!(!link.has_packet(boot_len), "peer credit is exhausted");
        assert!(
            link.receive(packet(CREDIT_UPDATE, (boot_len + 6) as u32, b""), boot_len)
                .is_err()
        );
        link.receive(packet(CREDIT_UPDATE, (boot_len + 5) as u32, b""), boot_len)?;
        assert_eq!(
            &Packet::parse(&link.next_packet(b"", b"", HEADER + CHUNK)?)?.data[..2],
            b"ef"
        );
        assert_eq!(device.queue_mailbox_tx(b"space")?, 5);
        Ok(())
    }

    #[test]
    fn mailbox_rx_credit_only_advances_when_reading_and_is_re_advertised()
    -> Result<(), &'static str> {
        let mut device = mailbox_ready()?;
        let boot_len = device.prefix.len() + device.app.len();
        let boot = boot_len as u32;
        let _ = device.link.next_packet(b"", b"", HEADER + 1)?;
        let rx = vec![b'y'; MAILBOX_WINDOW];
        device.link.receive(packet(RW, boot, &rx), boot_len)?;
        assert!(device.mailbox_has_input());
        assert!(
            device
                .link
                .receive(packet(RW, boot, b"over"), boot_len)
                .is_err()
        );
        let mut scratch = [0; 3];
        assert_eq!(device.read_mailbox_rx(&mut scratch)?, 3);
        assert_eq!(&scratch, b"yyy");
        assert!(
            device
                .link
                .receive(packet(RW, boot, b"a"), boot_len)
                .is_err()
        );
        let update = device.link.next_packet(b"", b"", HEADER)?;
        let update = Packet::parse(&update)?;
        assert_eq!(update.op, CREDIT_UPDATE);
        assert_eq!(update.forwarded, READY.len() as u32 + 3);
        device.link.receive(packet(RW, boot, b"abc"), boot_len)?;
        let mut close = packet(SHUTDOWN, boot, b"");
        close.flags = SHUTDOWN_BOTH;
        device.link.receive(close, boot_len)?;
        assert!(device.mailbox_closed());
        assert!(device.queue_mailbox_tx(b"closed").is_err());
        assert_eq!(
            Packet::parse(&device.link.next_packet(b"", b"", HEADER)?)?.op,
            RESET
        );
        assert!(!device.link.has_packet(boot_len));
        let mut out = vec![0; MAILBOX_WINDOW + 1];
        assert_eq!(device.read_mailbox_rx(&mut out)?, MAILBOX_WINDOW);
        assert_eq!(&out[MAILBOX_WINDOW - 3..MAILBOX_WINDOW], b"abc");
        assert!(!device.mailbox_has_input());
        assert_eq!(device.read_mailbox_rx(&mut out)?, 0);
        Ok(())
    }

    #[test]
    fn mailbox_credit_counters_follow_the_virtio_wraparound() -> Result<(), &'static str> {
        let mut device = mailbox_ready()?;
        let boot_len = device.prefix.len() + device.app.len();
        let link = &mut device.link;
        link.sent = u32::MAX - 1;
        link.forwarded = u32::MAX - 2;
        let _ = link.next_packet(b"", b"", HEADER + 1)?; // 0xad
        link.mailbox
            .as_mut()
            .ok_or("mailbox fixture")?
            .queue_tx(b"ab")?;
        let _ = link.next_packet(b"", b"", HEADER + CHUNK)?;
        assert_eq!(link.sent, 1);
        assert!(
            link.receive(packet(CREDIT_UPDATE, 2, b""), boot_len)
                .is_err()
        );
        link.receive(packet(CREDIT_UPDATE, 1, b""), boot_len)?;
        assert_eq!(link.available_credit(), 5);
        assert!(
            link.receive(packet(CREDIT_UPDATE, u32::MAX, b""), boot_len)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn mailbox_pump_refuses_oversized_guest_descriptor_before_completion()
    -> Result<(), &'static str> {
        let mut device = mailbox_ready()?;
        let _ = device.link.next_packet(b"", b"", HEADER + 1)?;
        let length = HEADER + MAILBOX_WINDOW + 1;
        let mut ram = vec![0; length + 64];
        let queue = &mut device.queues[1];
        queue.size = 1;
        queue.desc = 0;
        queue.avail = 16;
        queue.used = 24;
        queue.activate(&ram, 0)?;
        ram[0..8].copy_from_slice(&64u64.to_le_bytes());
        ram[8..12].copy_from_slice(&(length as u32).to_le_bytes());
        ram[18..20].copy_from_slice(&1u16.to_le_bytes());
        device.status = DRIVER_OK;
        assert_eq!(
            device.pump(&mut ram, 0),
            Err("virtqueue chain exceeds the packet limit")
        );
        assert_eq!(&ram[26..28], &[0, 0], "no used-ring completion");
        assert_eq!(device.read_mailbox_rx(&mut [0; 1])?, 0);
        Ok(())
    }

    #[test]
    fn reset_clears_status_and_interrupt_and_bad_features_never_start() -> Result<(), &'static str>
    {
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48])?;
        let mut ram = [];
        assert_eq!(device.read(0x008), 19);
        assert_eq!(device.read(0x034), u32::from(MAX_QUEUE));
        device.write(0x030, 3, &mut ram, 0)?;
        assert_eq!(device.read(0x034), 0);
        device.write(0x020, 7, &mut ram, 0)?;
        device.write(0x070, 11, &mut ram, 0)?;
        assert_eq!(device.read(0x070), 3);
        assert!(device.write(0x070, 15, &mut ram, 0).is_err());
        device.interrupt = true;
        device.write(0x070, 0, &mut ram, 0)?;
        assert_eq!(device.read(0x070), 0);
        assert!(!device.interrupt());
        assert!(!device.ready());
        Ok(())
    }

    const RX: usize = 0;
    const TX: usize = 1;
    const RING: usize = 8;

    /// A guest driver over plain memory: three split queues, driven only through MMIO.
    struct Guest {
        device: BootVsock<'static>,
        ram: Vec<u8>,
        posted: [u16; 3],
    }

    fn ring(queue: usize) -> [usize; 3] {
        let base = 0x1000 * (queue + 1);
        [base, base + 0x100, base + 0x200]
    }

    impl Guest {
        fn new(protocol: BootProtocol) -> Self {
            let mut guest = Self {
                device: BootVsock::new(protocol, b"app", &[7; 48]).expect("device"),
                ram: vec![0; 0x30000],
                posted: [0; 3],
            };
            for (offset, value) in [(0x70, 1), (0x70, 3), (0x24, 1), (0x20, 1), (0x70, 11)] {
                guest.write(offset, value).expect("negotiation");
            }
            for queue in 0..3 {
                let [desc, avail, used] = ring(queue);
                for (offset, value) in [
                    (0x30, queue),
                    (0x38, RING),
                    (0x80, desc),
                    (0x90, avail),
                    (0xa0, used),
                    (0x44, 1),
                ] {
                    guest.write(offset, value as u32).expect("queue setup");
                }
                assert_eq!(guest.device.read(0x044), 1);
            }
            guest.write(0x70, 15).expect("driver ok");
            guest
        }

        fn write(&mut self, offset: u64, value: u32) -> Result<(), &'static str> {
            self.device.write(offset, value, &mut self.ram, 0)
        }

        fn post(&mut self, queue: usize, address: usize, length: usize, flags: u16) {
            let [desc, avail, _] = ring(queue);
            let index = usize::from(self.posted[queue]) % RING;
            let entry = desc + index * 16;
            self.ram[entry..entry + 8].copy_from_slice(&(address as u64).to_le_bytes());
            self.ram[entry + 8..entry + 12].copy_from_slice(&(length as u32).to_le_bytes());
            self.ram[entry + 12..entry + 14].copy_from_slice(&flags.to_le_bytes());
            let slot = avail + 4 + index * 2;
            self.ram[slot..slot + 2].copy_from_slice(&(index as u16).to_le_bytes());
            self.posted[queue] += 1;
            self.ram[avail + 2..avail + 4].copy_from_slice(&self.posted[queue].to_le_bytes());
        }

        fn rx(&mut self, length: usize) -> usize {
            let address = 0x10000 + usize::from(self.posted[RX]) * 0x1000;
            self.post(RX, address, length, 2);
            address
        }

        fn send(&mut self, packet: &[u8]) -> Result<(), &'static str> {
            let address = 0x20000 + usize::from(self.posted[TX]) * 0x1000;
            self.ram[address..address + packet.len()].copy_from_slice(packet);
            self.post(TX, address, packet.len(), 0);
            self.write(0x50, 1)
        }

        fn received(&self, address: usize) -> Packet<'_> {
            let length = u32::from_le_bytes(
                self.ram[address + 24..address + 28]
                    .try_into()
                    .expect("length"),
            ) as usize;
            Packet::parse(&self.ram[address..address + HEADER + length]).expect("device packet")
        }
    }

    fn open() -> Vec<u8> {
        let mut request = packet(REQUEST, 0, b"");
        request.allocation = 4096;
        request.encode()
    }

    #[test]
    fn a_guest_driver_receives_the_boot_stream_through_its_own_queues() {
        let mut guest = Guest::new(BootProtocol::Mailbox);
        let response = guest.rx(2048);
        let boot = guest.rx(2048);
        assert!(!guest.device.interrupt());
        guest.send(&open()).expect("connect");
        assert_eq!(guest.received(response).op, RESPONSE);
        let data = guest.received(boot);
        assert_eq!(&data.data[..8], b"TMBOOT02");
        assert_eq!(&data.data[PREFIX..], b"app");
        assert_eq!(guest.device.read(0x060), 1);
        guest.write(0x064, 1).expect("acknowledge interrupt");
        assert!(!guest.device.interrupt());
        // A suppressed TX completion raises no interrupt.
        guest.ram[ring(TX)[1]] = 1;
        let mut ready = packet(RW, 47, READY);
        ready.allocation = 4096;
        guest.send(&ready.encode()).expect("ready");
        assert!(guest.device.ready());
        assert!(!guest.device.interrupt());
        let ack = guest.rx(2048);
        guest.device.begin_mailbox().expect("acknowledge");
        guest.device.pump(&mut guest.ram, 0).expect("pump");
        assert_eq!(guest.received(ack).data, [MAILBOX_ACK]);
        assert!(guest.device.interrupt());
    }

    #[test]
    fn hostile_queue_contents_end_the_exchange() {
        // The receive buffer cannot hold the response the device owes.
        let mut guest = Guest::new(BootProtocol::Mailbox);
        guest.rx(HEADER - 1);
        assert_eq!(
            guest.send(&open()),
            Err("virtqueue buffer too short for packet")
        );
        // A transmit packet shorter than its header.
        let mut guest = Guest::new(BootProtocol::Mailbox);
        assert_eq!(guest.send(&[0; HEADER - 1]), Err("short vsock header"));
        // A transmit chain longer than the stream can accept.
        let mut guest = Guest::new(BootProtocol::Mailbox);
        assert_eq!(
            guest.send(&[0; HEADER + READY.len() + 1]),
            Err("virtqueue chain exceeds the packet limit")
        );
        // Available indexes that run past the ring, on either queue.
        for (queue, error) in [
            (TX, "guest advanced the virtqueue beyond its size"),
            (RX, "guest advanced the virtqueue beyond its size"),
        ] {
            let mut guest = Guest::new(BootProtocol::Mailbox);
            guest.send(&open()).expect("connect");
            let avail = ring(queue)[1];
            guest.ram[avail + 2..avail + 4].copy_from_slice(&100_u16.to_le_bytes());
            assert_eq!(guest.write(0x50, 1), Err(error));
        }
        // The mailbox stream refuses a receive buffer without room for a header.
        let mut guest = Guest::new(BootProtocol::Mailbox);
        let boot_len = (guest.device.prefix.len() + guest.device.app.len()) as u32;
        guest.rx(2048);
        guest.rx(2048);
        guest.send(&open()).expect("connect");
        let mut ready = packet(RW, boot_len, READY);
        ready.allocation = 4096;
        guest.send(&ready.encode()).expect("ready");
        guest.device.begin_mailbox().expect("mailbox");
        guest.rx(HEADER - 1);
        assert_eq!(
            guest.write(0x50, 0),
            Err("virtqueue buffer too short for vsock header")
        );
        assert_eq!(
            guest.write(0x70, 0),
            Err("guest reset virtio during the mailbox session")
        );
    }

    #[test]
    fn mmio_refuses_registers_and_values_outside_the_virtio_protocol() {
        let mut guest = Guest::new(BootProtocol::Mailbox);
        for (offset, value, error) in [
            (0x20, 1, "virtio features changed after negotiation"),
            (
                0x70,
                15 | FAILED,
                "guest rejected or cleared virtio device status",
            ),
            (0x70, 3, "guest rejected or cleared virtio device status"),
            (0x38, 4, "guest modified a ready virtqueue"),
            (0x44, 0, "invalid virtqueue readiness change"),
            (0x44, 2, "invalid virtqueue readiness change"),
            (0x50, 3, "unexpected virtio-MMIO write"),
            (0x1000, 0, "unexpected virtio-MMIO write"),
        ] {
            assert_eq!(
                guest.write(offset, value),
                Err(error),
                "{offset:#x}={value}"
            );
        }
        guest.write(0x30, 3).expect("selector");
        assert_eq!(guest.device.read(0x044), 0);
        assert_eq!(guest.write(0x38, 4), Err("invalid virtqueue index"));
        // An orderly reset restores a fresh device that must negotiate again.
        guest.write(0x70, 0).expect("reset");
        assert_eq!(guest.device.read(0x044), 0);
        assert_eq!(guest.device.read(0x010), 0);
        guest.write(0x014, 1).expect("device page");
        assert_eq!(guest.device.read(0x010), 1);
        assert_eq!(guest.device.read(0x100), GUEST_CID as u32);
        assert_eq!(guest.device.read(0x000), 0x7472_6976);
        assert_eq!(guest.device.read(0x004), 2);
        assert_eq!(guest.device.read(0x00c), 0x544d);
        assert_eq!(guest.device.read(0x200), 0);
        // Not yet DRIVER_OK: a notification is ignored.
        guest.write(0x50, 1).expect("ignored notify");
        guest.write(0x24, 2).expect("page");
        guest.write(0x20, 0).expect("empty page");
        assert_eq!(guest.write(0x20, 1), Err("invalid virtio feature page"));
        assert_eq!(guest.write(0x38, 0x1_0000), Err("invalid queue size"));
        guest.write(0x38, 8).expect("size");
        // A high address word is honoured, so the ring falls outside guest RAM.
        guest.write(0x84, 1).expect("high descriptor word");
        guest.write(0x94, 0).expect("high available word");
        guest.write(0xa4, 0).expect("high used word");
        guest.write(0x90, 0x1100).expect("available ring");
        guest.write(0xa0, 0x1200).expect("used ring");
        assert_eq!(
            guest.write(0x44, 1),
            Err("virtqueue range outside guest RAM")
        );
        // Deactivating before DRIVER_OK discards the queue configuration.
        guest.write(0x44, 0).expect("discard");
        assert_eq!(
            guest.write(0x44, 1),
            Err("invalid virtqueue size or alignment")
        );
        assert_eq!(
            guest.write(0x70, 15),
            Err("virtio driver started before configuring the three queues")
        );
    }

    #[test]
    fn stream_state_refuses_out_of_order_guest_and_host_actions() {
        assert!(BootVsock::new(BootProtocol::Mailbox, b"", &[0; 48]).is_err());
        assert!(BootVsock::builder_job(b"", &[0; 48], 1).is_err());
        let mut device = BootVsock::new(BootProtocol::Mailbox, b"app", &[0; 48]).expect("device");
        assert_eq!(
            device.read_mailbox_rx(&mut [0]),
            Err("mailbox has not begun")
        );
        assert!(!device.mailbox_closed());
        assert_eq!(
            device.link.next_packet(b"", b"", HEADER),
            Err("vsock boot stream is not connected")
        );
        device
            .link
            .receive(packet(REQUEST, 0, b""), 3)
            .expect("connect");
        let mut second = packet(REQUEST, 0, b"");
        second.port += 1;
        assert_eq!(
            device.link.receive(second, 3),
            Err("a second vsock stream is not supported")
        );
        for op in [CREDIT_REQUEST, CREDIT_UPDATE] {
            assert_eq!(
                device.link.receive(packet(op, 0, b"data"), 3),
                Err("unexpected vsock operation on the boot stream")
            );
        }
        let _ = device.link.next_packet(b"", b"app", HEADER);
        device.link.allocation = 0;
        assert_eq!(
            device.link.next_packet(b"", b"app", HEADER),
            Err("no boot bytes available for vsock credit")
        );
        assert_eq!(
            device.link.receive(packet(SHUTDOWN, 0, b""), 3),
            Err("guest closed the boot stream before readiness was acknowledged")
        );

        // A builder-job link without result storage never accepts readiness bytes.
        let mut device =
            BootVsock::new(BootProtocol::BuilderJob, b"app", &[0; 48]).expect("device");
        device
            .link
            .receive(packet(REQUEST, 0, b""), 0)
            .expect("connect");
        assert_eq!(
            device.link.receive(packet(RW, 0, b"x"), 0),
            Err("missing builder result stream")
        );

        // After the host acknowledges, closing the builder stream changes nothing.
        let mut device = BootVsock::builder_job(b"job", &[0; 48], 8).expect("device");
        device
            .link
            .receive(packet(REQUEST, 0, b""), 0)
            .expect("connect");
        device.link.acknowledged = true;
        for op in [SHUTDOWN, RESET] {
            device.link.receive(packet(op, 0, b""), 0).expect("close");
            assert!(device.builder_result().is_none());
        }
    }

    #[test]
    fn mailbox_reset_closes_without_a_reply_and_unknown_operations_are_refused() {
        let mut device = mailbox_ready().expect("mailbox");
        let boot_len = device.prefix.len() + device.app.len();
        let boot = boot_len as u32;
        assert_eq!(
            device.link.receive(packet(SHUTDOWN, boot, b""), boot_len),
            Err("unexpected vsock operation on the mailbox stream")
        );
        let mut odd = packet(RESET, boot, b"");
        odd.flags = 1;
        assert!(device.link.receive(odd, boot_len).is_err());
        device
            .link
            .receive(packet(RESET, boot, b""), boot_len)
            .expect("reset");
        assert!(device.mailbox_closed());
        assert!(!device.link.has_packet(boot_len));
    }

    #[test]
    fn hostile_packets_and_rings_never_panic() {
        // Whatever the guest sends as a packet.
        crate::fuzz_support::fuzz(&open(), |bytes| {
            let mut guest = Guest::new(BootProtocol::Mailbox);
            guest.rx(2048);
            if bytes.len() <= 0x1000 {
                let _ = guest.send(bytes);
            }
        });
        // Whatever the guest writes into its transmit ring.
        let mut guest = Guest::new(BootProtocol::Mailbox);
        guest.rx(2048);
        let address = 0x20000;
        let packet = open();
        guest.ram[address..address + packet.len()].copy_from_slice(&packet);
        guest.post(TX, address, packet.len(), 0);
        let [desc, ..] = ring(TX);
        let rings = desc..desc + 0x210;
        let seed = guest.ram[rings.clone()].to_vec();
        crate::fuzz_support::fuzz(&seed, |bytes| {
            let mut guest = Guest::new(BootProtocol::Mailbox);
            guest.rx(2048);
            guest.ram[address..address + packet.len()].copy_from_slice(&packet);
            let len = bytes.len().min(rings.len());
            guest.ram[rings.start..rings.start + len].copy_from_slice(&bytes[..len]);
            let _ = guest.write(0x50, 1);
        });
    }
}
