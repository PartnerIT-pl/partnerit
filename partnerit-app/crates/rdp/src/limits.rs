//! Bounds on what the server can make this client hold in memory.
//!
//! The server chooses the size of the desktop (at the connection and at every reactivation), of the pointers it sends
//! and of the messages it sends in parts. IronRDP takes those numbers as they come: it allocates the picture, keeps every
//! pointer under the index the server gave it, and collects the parts of a message until the last one arrives. Its own
//! limits cover the codecs and the graphics pipeline, not these. So the numbers are checked here, before IronRDP sees them,
//! and a server beyond a bound ends the session with a reason ([`EndReason::Protocol`](crate::EndReason)). The bounds are
//! far above what real use needs; the arithmetic is at each of them.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use ironrdp_core::{decode, decode_cursor, ReadCursor};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, Fragmentation};
use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::Action;
use ironrdp_session::image::DecodedImage;

/// The most pixels of a desktop: 8192 x 8192 = 67,108,864, 4 bytes each, is a picture of 256 MiB. Four 5K monitors side by
/// side (20480 x 2880 = 58,982,400) and eight 4K ones (66,355,200) are below it. IronRDP's graphics pipeline has the same
/// bound for its surfaces, and the VNC client for its picture (`partnerit-vnc`).
const MAX_DESKTOP_PIXELS: u64 = 8192 * 8192;
/// One fast-path update sent in parts. The client announces that it reassembles at most 8 MiB (IronRDP's
/// `MultifragmentUpdate` capability), so a server that keeps to it stays 8 times below this.
const MAX_UPDATE: usize = 64 * 1024 * 1024;
/// The unfinished messages of all virtual channels together, and one message of a dynamic channel. The largest honest one
/// is a clipboard text: 128 MiB is 64 million UTF-16 characters. (The clipboard drops a text above its own limit
/// of 1 MiB later, but copying one in the session must not end the connection.) A drive write is one message of at
/// most a few MiB.
const MAX_MESSAGE: usize = 128 * 1024 * 1024;
/// The pictures of all pointers the server has put in the pointer cache. The largest pointer is 384 x 384 pixels, 590 KB as
/// RGBA, so more than 200 of those fit, and 32,768 ordinary ones of 32 x 32 (4 KB). A server uses as many indexes as the
/// client announces for the cache, far fewer than either.
const MAX_POINTERS: usize = 128 * 1024 * 1024;

/// The picture of a desktop of `width` x `height`, or the reason why there is none: the only place that makes one.
pub(crate) fn new_image(width: u16, height: u16) -> Result<DecodedImage, String> {
    let pixels = u64::from(width) * u64::from(height);
    if pixels > MAX_DESKTOP_PIXELS {
        return Err(format!("the server set a desktop of {width}x{height} pixels; this client opens one of at most {MAX_DESKTOP_PIXELS} pixels"));
    }
    Ok(DecodedImage::new(PixelFormat::RgbA32, width, height))
}

/// Follows the server's frames of one connection and says when it goes beyond a bound. It reads headers only and copies
/// nothing but the first 9 bytes of a dynamic channel's message.
pub(crate) struct Limits {
    /// The channels that carry no virtual channel data: the I/O channel and the message channel.
    not_virtual: [Option<u16>; 2],
    /// The static channel that carries the dynamic ones (DRDYNVC).
    dynamic: Option<u16>,
    /// Bytes of the fast-path update being sent in parts.
    update: usize,
    /// Bytes of the unfinished message of each static channel.
    messages: HashMap<u16, usize>,
    /// The start of the unfinished message of the dynamic channels' static channel, and its length so far.
    head: Vec<u8>,
    dynamic_len: usize,
    /// The unfinished messages of the dynamic channels: the announced length and what came of it.
    unfinished: HashMap<u32, (usize, usize)>,
    pointers: Vec<Weak<DecodedPointer>>,
}

impl Limits {
    pub(crate) fn new(io_channel: u16, message_channel: Option<u16>, dynamic: Option<u16>) -> Limits {
        Limits { not_virtual: [Some(io_channel), message_channel], dynamic, update: 0, messages: HashMap::new(), head: Vec::new(), dynamic_len: 0, unfinished: HashMap::new(), pointers: Vec::new() }
    }

    /// The I/O channel after a reactivation.
    pub(crate) fn set_io_channel(&mut self, id: u16) {
        self.not_virtual[0] = Some(id);
    }

    /// One frame of the server, before IronRDP processes it. A frame that cannot be read is not judged here: IronRDP reads
    /// it next and reports the error.
    pub(crate) fn frame(&mut self, action: Action, frame: &[u8]) -> Result<(), String> {
        match action {
            Action::FastPath => self.fast_path(frame),
            Action::X224 => match decode::<X224<McsMessage<'_>>>(frame) {
                Ok(X224(McsMessage::SendDataIndication(SendDataIndication { channel_id, user_data, .. }))) if !self.not_virtual.contains(&Some(channel_id)) => {
                    self.chunk(channel_id, &user_data)
                }
                _ => Ok(()),
            },
        }
    }

    fn fast_path(&mut self, frame: &[u8]) -> Result<(), String> {
        let mut src = ReadCursor::new(frame);
        if decode_cursor::<FastPathHeader>(&mut src).is_err() {
            return Ok(());
        }
        while !src.is_empty() {
            let Ok(part) = decode_cursor::<FastPathUpdatePdu<'_>>(&mut src) else { return Ok(()) };
            match part.fragmentation {
                Fragmentation::Single | Fragmentation::Last => self.update = 0,
                Fragmentation::First => self.update = part.data.len(),
                Fragmentation::Next => self.update += part.data.len(),
            }
            if self.update > MAX_UPDATE {
                return Err(format!("the server sent a screen update larger than {MAX_UPDATE} bytes in parts"));
            }
        }
        Ok(())
    }

    /// One chunk of a static channel's message.
    fn chunk(&mut self, channel: u16, data: &[u8]) -> Result<(), String> {
        let mut src = ReadCursor::new(data);
        let Ok(header) = decode_cursor::<ChannelPduHeader>(&mut src) else { return Ok(()) };
        let chunk = src.remaining();
        let first = header.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let last = header.flags.contains(ChannelControlFlags::FLAG_LAST);
        // Without either flag and without a message begun, IronRDP takes the chunk as a whole message.
        let begun = self.messages.contains_key(&channel);
        if header.length as usize > MAX_MESSAGE {
            return Err(too_large(header.length as usize));
        }
        if self.dynamic == Some(channel) {
            if first || !begun {
                self.head.clear();
                self.dynamic_len = 0;
            }
            let had = self.head.len();
            // Command, channel id and length of a DYNVC_DATA_FIRST: 1 + 4 + 4 bytes.
            self.head.extend_from_slice(&chunk[..chunk.len().min(9 - had)]);
            self.dynamic_len += chunk.len();
            // Judged once, with the chunk that completes the header.
            if let Some(length) = first_length(&self.head).filter(|_| first_length(&self.head[..had]).is_none()) {
                if length > MAX_MESSAGE {
                    return Err(too_large(length));
                }
            }
            if last || (!first && !begun) {
                self.dynamic_part()?;
            }
        }
        if last || (!first && !begun) {
            self.messages.remove(&channel);
            return Ok(());
        }
        let held = self.messages.entry(channel).or_default();
        *held = if first { 0 } else { *held } + chunk.len();
        let held: usize = self.messages.values().sum();
        if held > MAX_MESSAGE {
            return Err(too_large(held));
        }
        Ok(())
    }

    /// A whole message of the dynamic channels' static channel: a part of a dynamic channel's message. IronRDP keeps the parts
    /// of each channel until its last one, so the messages still unfinished count together, by the length they announced.
    fn dynamic_part(&mut self) -> Result<(), String> {
        let Some((command, id, header)) = dynamic_header(&self.head) else { return Ok(()) };
        let came = self.dynamic_len.saturating_sub(header);
        match command {
            DATA_FIRST => {
                let length = first_length(&self.head).unwrap_or(0);
                self.unfinished.insert(id, (length, came));
            }
            DATA => {
                if let Some((_, had)) = self.unfinished.get_mut(&id) {
                    *had += came;
                }
            }
            CLOSE => {
                self.unfinished.remove(&id);
            }
            // The compressed forms do not say how much came: judged one by one, by the announced length above.
            _ => {}
        }
        if self.unfinished.get(&id).is_some_and(|(length, had)| had >= length) {
            self.unfinished.remove(&id);
        }
        let held: usize = self.unfinished.values().map(|(length, _)| length).sum();
        if held > MAX_MESSAGE {
            return Err(format!("the server began messages of {held} bytes on its dynamic channels and finished none of them; this client takes at most {MAX_MESSAGE}"));
        }
        Ok(())
    }

    /// A pointer the server showed (a new one, or one of the cache again). IronRDP's cache keeps every pointer until
    /// the server reuses its index; the ones still alive are the ones it holds.
    pub(crate) fn pointer(&mut self, pointer: &Arc<DecodedPointer>) -> Result<(), String> {
        let new = Arc::downgrade(pointer);
        if self.pointers.iter().any(|p| p.ptr_eq(&new)) {
            return Ok(());
        }
        self.pointers.push(new);
        let mut held = 0;
        self.pointers.retain(|p| p.upgrade().is_some_and(|p| {
            held += p.bitmap_data.len();
            true
        }));
        if held > MAX_POINTERS {
            return Err(format!("the server sent pointers of more than {MAX_POINTERS} bytes"));
        }
        Ok(())
    }
}

fn too_large(bytes: usize) -> String {
    format!("the server sent a channel message of {bytes} bytes; this client takes at most {MAX_MESSAGE}")
}

/// Commands of a dynamic channel's PDU (MS-RDPEDYC 2.2.1.1).
const DATA_FIRST: u8 = 2;
const DATA: u8 = 3;
const CLOSE: u8 = 4;

/// The size of a field whose two bits say so (MS-RDPEDYC 2.2.1.1).
fn field(bits: u8) -> usize {
    match bits & 3 {
        0 => 1,
        1 => 2,
        _ => 4,
    }
}

fn number(bytes: &[u8]) -> usize {
    bytes.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b))
}

/// The command, the channel id and the length of the header of a dynamic channel's PDU.
fn dynamic_header(head: &[u8]) -> Option<(u8, u32, usize)> {
    let b = *head.first()?;
    let at = 1 + field(b);
    let id = u32::try_from(number(head.get(1..at)?)).ok()?;
    Some((b >> 4, id, if b >> 4 == DATA_FIRST { at + field(b >> 2) } else { at }))
}

/// The whole length a dynamic channel's message announces in its first part (MS-RDPEDYC 2.2.3.1 and 2.2.3.3), when `head`
/// starts such a part and holds the length.
fn first_length(head: &[u8]) -> Option<usize> {
    let b = *head.first()?;
    // DYNVC_DATA_FIRST and DYNVC_DATA_FIRST_COMPRESSED.
    if !matches!(b >> 4, 2 | 6) {
        return None;
    }
    let at = 1 + field(b);
    Some(number(head.get(at..at + field(b >> 2))?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::fast_path::{EncryptionFlags, UpdateCode};
    use std::borrow::Cow;

    const IO: u16 = 1003;
    const DYNAMIC: u16 = 1005;
    const CLIP: u16 = 1004;

    fn limits() -> Limits {
        Limits::new(IO, Some(1010), Some(DYNAMIC))
    }

    #[test]
    fn a_desktop_size_is_checked_before_its_picture_is_allocated() {
        for (w, h) in [(1920, 1080), (4 * 5120, 2880), (4 * 3840, 2 * 2160), (7680, 4320)] {
            let image = new_image(w, h).unwrap();
            assert_eq!((image.width(), image.height()), (w, h));
        }
        for (w, h) in [(u16::MAX, u16::MAX), (8193, 8192)] {
            let e = new_image(w, h).err().unwrap();
            assert!(e.contains(&format!("{w}x{h}")), "{e}");
        }
    }

    fn update(fragmentation: Fragmentation, data: &[u8]) -> Vec<u8> {
        let pdu = encode_vec(&FastPathUpdatePdu { fragmentation, update_code: UpdateCode::SurfaceCommands, compression_flags: None, compression_type: None, data }).unwrap();
        let mut frame = encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), pdu.len())).unwrap();
        frame.extend_from_slice(&pdu);
        frame
    }

    #[test]
    fn an_update_in_parts_is_bounded() {
        let mut l = limits();
        let data = vec![0u8; 16 * 1024];
        // The 8 MiB the client announces, twice in a row.
        for _ in 0..2 {
            l.frame(Action::FastPath, &update(Fragmentation::First, &data)).unwrap();
            for _ in 0..510 {
                l.frame(Action::FastPath, &update(Fragmentation::Next, &data)).unwrap();
            }
            l.frame(Action::FastPath, &update(Fragmentation::Last, &data)).unwrap();
            assert_eq!(l.update, 0);
        }
        l.frame(Action::FastPath, &update(Fragmentation::First, &data)).unwrap();
        let next = update(Fragmentation::Next, &data);
        let n = (0..10_000).find(|_| l.frame(Action::FastPath, &next).is_err()).expect("no bound");
        assert_eq!(n + 2, MAX_UPDATE / data.len() + 1);
    }

    fn chunk(channel_id: u16, length: u32, flags: ChannelControlFlags, data: &[u8]) -> Vec<u8> {
        let mut user_data = encode_vec(&ChannelPduHeader { length, flags }).unwrap();
        user_data.extend_from_slice(data);
        encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication { initiator_id: 1002, channel_id, user_data: Cow::Owned(user_data) }))).unwrap()
    }

    #[test]
    fn a_channel_message_in_parts_is_bounded() {
        let (first, last, none) = (ChannelControlFlags::FLAG_FIRST, ChannelControlFlags::FLAG_LAST, ChannelControlFlags::empty());
        let mut l = limits();
        // A message whose declared length is beyond the bound: refused with its first chunk.
        let e = l.frame(Action::X224, &chunk(CLIP, u32::MAX, first, &[0; 1600])).unwrap_err();
        assert!(e.contains("4294967295"), "{e}");
        // Chunks that go on without a last one, whatever length they declare.
        let data = vec![0u8; 16 * 1024];
        let mut l = limits();
        l.frame(Action::X224, &chunk(CLIP, 1000, first | ChannelControlFlags::PACKET_COMPRESSED, &data)).unwrap();
        let next = chunk(CLIP, 1000, none, &data);
        assert!((0..MAX_MESSAGE / data.len()).any(|_| l.frame(Action::X224, &next).is_err()), "no bound");
        // Whole messages one after another are not added up, and neither is the I/O channel's data.
        let mut l = limits();
        for _ in 0..3 * MAX_MESSAGE / data.len() {
            l.frame(Action::X224, &chunk(CLIP, data.len() as u32, first | last, &data)).unwrap();
        }
        l.frame(Action::X224, &chunk(IO, u32::MAX, first, &data)).unwrap();
        assert!(l.messages.is_empty());
    }

    #[test]
    fn a_dynamic_channels_message_is_bounded_by_its_announced_length() {
        let (first, last) = (ChannelControlFlags::FLAG_FIRST, ChannelControlFlags::FLAG_LAST);
        // DYNVC_DATA_FIRST, a channel id of 1 byte, a length of 4 bytes.
        let part = |length: u32| {
            let mut m = vec![0x28, 7];
            m.extend_from_slice(&length.to_le_bytes());
            m.extend_from_slice(b"data");
            m
        };
        let whole = |m: &[u8]| limits().frame(Action::X224, &chunk(DYNAMIC, m.len() as u32, first | last, m));
        whole(&part(32 * 1024 * 1024)).unwrap();
        let e = whole(&part(u32::MAX)).unwrap_err();
        assert!(e.contains("4294967295"), "{e}");
        // The header in two chunks.
        let m = part(u32::MAX);
        let mut l = limits();
        l.frame(Action::X224, &chunk(DYNAMIC, m.len() as u32, first, &m[..3])).unwrap();
        l.frame(Action::X224, &chunk(DYNAMIC, m.len() as u32, last, &m[3..])).unwrap_err();
        // DYNVC_DATA has no length: its bytes are only data.
        whole(&[0x38, 7, 0xff, 0xff, 0xff, 0xff, 0xff]).unwrap();
        assert_eq!(first_length(&[0x64, 7, 0x34, 0x12]), Some(0x1234));
    }

    #[test]
    fn the_unfinished_messages_of_all_dynamic_channels_are_bounded_together() {
        let whole = ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST;
        let send = |l: &mut Limits, m: &[u8]| l.frame(Action::X224, &chunk(DYNAMIC, m.len() as u32, whole, m));
        let first = |id: u8, length: u32, data: &[u8]| [&[0x28, id][..], &length.to_le_bytes(), data].concat();
        let next = |id: u8, data: &[u8]| [&[0x30, id][..], data].concat();
        const THIRD: u32 = (MAX_MESSAGE / 3) as u32;
        let mut l = limits();
        for id in 0..3 {
            send(&mut l, &first(id, THIRD, b"data")).unwrap();
        }
        let e = send(&mut l, &first(3, THIRD, b"data")).unwrap_err();
        assert!(e.contains("dynamic channels"), "{e}");
        // Finished and closed ones do not count.
        let mut l = limits();
        for id in 0..250 {
            send(&mut l, &first(id, 10, b"01234")).unwrap();
            assert_eq!(l.unfinished.len(), 1);
            send(&mut l, &next(id, b"56789")).unwrap();
            assert!(l.unfinished.is_empty());
            send(&mut l, &first(id, THIRD, b"data")).unwrap();
            send(&mut l, &[0x40, id]).unwrap();
            send(&mut l, &next(id, b"one part")).unwrap();
        }
        assert!(l.unfinished.is_empty());
    }

    #[test]
    fn the_pointer_cache_is_bounded() {
        let pointer = || Arc::new(DecodedPointer { width: 384, height: 384, hotspot_x: 0, hotspot_y: 0, bitmap_data: vec![0; 384 * 384 * 4] });
        let mut l = limits();
        // One index reused, and one pointer shown again and again: nothing adds up.
        let kept = pointer();
        for _ in 0..1000 {
            l.pointer(&pointer()).unwrap();
            l.pointer(&kept).unwrap();
        }
        assert!(l.pointers.len() <= 2);
        let mut cache = Vec::new();
        let n = (0..1000).find(|_| {
            cache.push(pointer());
            l.pointer(cache.last().unwrap()).is_err()
        });
        assert!((200..250).contains(&n.expect("no bound")), "{n:?}");
    }
}
