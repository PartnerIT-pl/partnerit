//! The core's side: one [`Encoder`] per open view. See the crate's head for the steps and the messages.

use crate::{Header, Rect, BLOCK, FLAG_KEY, FLAG_LAST, FORMAT_COPY, FORMAT_JPEG, FORMAT_PALETTE, FORMAT_REF, FORMAT_STORE, HEADER, PALETTE_MAX, SLOTS, TILE};
use std::collections::{HashMap, HashSet};
use std::hash::Hasher;
use std::io::Write;

/// The least changed tiles for which a scroll is looked for (spike 9.10b).
const SCROLL_MIN_TILES: usize = 8;
/// The least rows that must vote for one move (spike 9.10b).
const SCROLL_MIN_VOTES: u32 = 24;
/// A row whose content occurs more often than this in the previous picture (an empty line) does not vote.
const SCROLL_MAX_REPEATS: usize = 4;
/// The least rows a copied band has (spike 9.10b).
const COPY_MIN_ROWS: usize = 32;
/// The least columns a copied band has: a narrower copy saves less than its message.
const COPY_MIN_COLUMNS: usize = TILE;
/// A block found in the cache is kept again, in a new slot, when this many blocks were kept after it: so a block in
/// use (a caret's two states, a menu's background) does not fall out of the ring of slots. The spike's cache was a
/// least-recently-used list; a ring with this refresh keeps the slots the window has to manage to a plain array.
const REFRESH_AFTER: u64 = (SLOTS / 2) as u64;
/// A tile that changed in at least this many of the last 8 updates is moving.
const MOTION_UPDATES: u32 = 5;
/// A tile was sent as JPEG lately when it was within the last this many updates.
const LOSSY_UPDATES: u8 = 8;
/// A region of moving tiles is a video when at least one in this many of its tiles was sent as JPEG lately: the
/// dark and flat parts of a video have few colours and go as palettes until the region is taken as a whole.
const MOTION_LOSSY_SHARE: usize = 4;

/// How coarse the palettes of an update are at a JPEG quality (job-4lj.131): 0 at the qualities a view starts at and
/// above (the palettes as before: exact, or reduced to 256 colours), 1 and 2 at the lower half of the levels, where the
/// link holds a view's picture coarse (`partnerit-link`, `Adapt::coarse`). A view starts at quality 65 and its level
/// changes only on its updates, so a coarse step there would stay on a still desktop that a fast link could carry.
fn coarseness(quality: u8) -> u8 {
    match quality {
        60.. => 0,
        50..60 => 1,
        _ => 2,
    }
}

/// Per coarseness step: the largest difference in a channel at which a palette's colour is drawn as a more frequent one
/// ([`Indexed::merged`]). Measured on the recorded scenes of the 9.10d spike (job-4lj.131), the bytes of the scenes
/// without video at quality 55 / 45 against 85, with the fast deflate: tolerances 12 / 24 gave 52-90 % / 46-88 %,
/// 16 / 32 gave 50-89 % / 41-83 %, 24 / 48 gave 46-88 % / 36-82 %; at quality 45 the themed desktop's last picture had
/// 4-18 %, 7-26 % and 11-28 % of its pixels off by more than 16 in a channel (0-7 % before), most of them in the
/// gradient wallpaper's bands. With the deflate below, 16 / 32 gave 42-65 % / 35-62 %.
const TOLERANCE: [u8; 3] = [0, 16, 32];

/// The deflate level of a palette's indices at a coarseness step. At the coarse steps the link is the bottleneck and
/// merged colours leave long runs that a slower level finds: on the recorded scenes level 6 made the scenes 11-37 %
/// smaller than the fast level at quality 45 (level 9 1-2 % smaller still, at up to 3 ms more an update), at up to
/// 2.3 ms more an update and 2-6 ms more for a whole desktop.
fn deflate_level(step: u8) -> flate2::Compression {
    if step == 0 {
        flate2::Compression::fast()
    } else {
        flate2::Compression::default()
    }
}

/// What one update became.
#[derive(Debug, Default)]
pub struct Encoded {
    /// The messages, in order; the last one is flagged last. Empty when nothing changed.
    pub messages: Vec<Vec<u8>>,
    /// Bytes of all messages.
    pub bytes: usize,
    /// Bytes of the JPEG messages: the part the view's quality changes.
    pub jpeg_bytes: usize,
    /// Bytes of the palette messages: at the lower qualities they get coarser too (job-4lj.131).
    pub palette_bytes: usize,
    /// It is a key update.
    pub key: bool,
}

/// The block cache as the window holds it: which block content (its hash) is in which slot.
struct Cache {
    by_hash: HashMap<u128, u16>,
    /// Per slot: the hash of its block, the number of the store that put it there and how coarse the block was then
    /// (the most of its tiles' [`Encoder::coarse`]); `None` when empty.
    slots: Vec<Option<(u128, u64, u8)>>,
    /// The next slot to fill.
    next: usize,
    /// Blocks kept so far.
    stores: u64,
}

impl Cache {
    fn new() -> Cache {
        Cache { by_hash: HashMap::new(), slots: vec![None; SLOTS], next: 0, stores: 0 }
    }

    /// Forgets every block: the window's slots are then overwritten before they are referenced again.
    fn clear(&mut self) {
        self.by_hash.clear();
        self.slots.iter_mut().for_each(|s| *s = None);
        self.next = 0;
    }

    fn get(&self, hash: u128) -> Option<u16> {
        self.by_hash.get(&hash).copied()
    }

    fn stale(&self, slot: u16) -> bool {
        self.slots[usize::from(slot)].is_some_and(|(_, at, _)| self.stores - at >= REFRESH_AFTER)
    }

    /// How coarse the block in the slot is.
    fn coarse(&self, slot: u16) -> u8 {
        self.slots[usize::from(slot)].map_or(0, |(_, _, c)| c)
    }

    /// Keeps a block in the next slot of the ring; the block that was there is forgotten.
    fn put(&mut self, hash: u128, coarse: u8) -> u16 {
        let slot = self.next;
        if let Some((old, ..)) = self.slots[slot] {
            if self.by_hash.get(&old) == Some(&(slot as u16)) {
                self.by_hash.remove(&old);
            }
        }
        self.slots[slot] = Some((hash, self.stores, coarse));
        self.by_hash.insert(hash, slot as u16);
        self.stores += 1;
        self.next = (slot + 1) % SLOTS;
        slot as u16
    }
}

/// One view's encoder: the source's picture now, the picture the window holds, the damage since the last update and
/// the mirror of the window's block cache.
pub struct Encoder {
    width: usize,
    height: usize,
    /// The source's picture (RGBA).
    cur: Vec<u8>,
    /// The picture the window holds, as source pixels (a rectangle sent as JPEG or as a reduced palette counts as its
    /// source: the window keeps the approximation until the source changes there, as it did before this package; a
    /// coarse palette's tiles are also sent again once an update's quality allows better, see [`Encoder::coarse`]).
    prev: Vec<u8>,
    damage: Vec<Rect>,
    key: bool,
    seq: u16,
    cache: Cache,
    /// Per tile: whether it changed in each of the last 8 updates, the latest in the lowest bit.
    history: Vec<u8>,
    /// Per tile: the updates left until a JPEG that covered it no longer counts as recent.
    lossy: Vec<u8>,
    /// Per tile: how coarse the palette the window's picture there came from was ([`coarseness`]; 0 for the top
    /// levels' picture and for JPEG). A tile coarser than an update's quality allows is sent again in it.
    coarse: Vec<u8>,
}

impl Encoder {
    /// An encoder for a desktop of this size; its first update is a key.
    pub fn new(width: u16, height: u16) -> Encoder {
        let (w, h) = (usize::from(width), usize::from(height));
        let tiles = w.div_ceil(TILE) * h.div_ceil(TILE);
        Encoder {
            width: w,
            height: h,
            cur: vec![0; w * h * 4],
            prev: vec![0; w * h * 4],
            damage: Vec::new(),
            key: true,
            seq: 0,
            cache: Cache::new(),
            history: vec![0; tiles],
            lossy: vec![0; tiles],
            coarse: vec![0; tiles],
        }
    }

    pub fn size(&self) -> (u16, u16) {
        (self.width as u16, self.height as u16)
    }

    /// The desktop has another size: the picture starts black and the next update is a key.
    pub fn resize(&mut self, width: u16, height: u16) {
        let seq = self.seq;
        *self = Encoder::new(width, height);
        self.seq = seq;
    }

    /// The next update is a key (the window asked for one).
    pub fn request_key(&mut self) {
        self.key = true;
    }

    /// Something waits to be sent: damage, or a key.
    pub fn pending(&self) -> bool {
        self.key || !self.damage.is_empty()
    }

    /// The window holds a part of the picture coarser than an update at `quality` would send (palettes sent at a lower
    /// quality, job-4lj.131): an update at `quality` sharpens it, even when nothing changed.
    pub fn coarser_than(&self, quality: u8) -> bool {
        let step = coarseness(quality);
        self.coarse.iter().any(|c| *c > step)
    }

    /// A changed rectangle of the source, RGBA; the part outside the desktop is ignored.
    pub fn paint(&mut self, x: u16, y: u16, width: u16, height: u16, rgba: &[u8]) {
        let (x, y, w, h) = (usize::from(x), usize::from(y), usize::from(width), usize::from(height));
        if rgba.len() < w * h * 4 || x >= self.width || y >= self.height {
            return;
        }
        let cw = w.min(self.width - x);
        let ch = h.min(self.height - y);
        if cw == 0 || ch == 0 {
            return;
        }
        for row in 0..ch {
            let src = &rgba[row * w * 4..(row * w + cw) * 4];
            let at = ((y + row) * self.width + x) * 4;
            self.cur[at..at + cw * 4].copy_from_slice(src);
        }
        self.damage.push(Rect { x, y, width: cw, height: ch });
    }

    /// The source's whole picture (the web view's screencast): the damage is the desktop.
    pub fn paint_frame(&mut self, rgba: &[u8]) {
        let (w, h) = self.size();
        self.paint(0, 0, w, h, rgba);
    }

    /// Turns what changed since the last update into messages, with the rectangles of many colours as JPEG of
    /// `quality`.
    pub fn encode(&mut self, quality: u8) -> Encoded {
        if self.width == 0 || self.height == 0 {
            self.damage.clear();
            self.key = false;
            return Encoded::default();
        }
        let key = self.key;
        let step = coarseness(quality);
        let (tw, th) = (self.width.div_ceil(TILE), self.height.div_ceil(TILE));
        let mut dirty = vec![false; tw * th];
        if key {
            self.cache.clear();
            dirty.iter_mut().for_each(|d| *d = true);
        } else {
            for r in &self.damage {
                for ty in r.y / TILE..(r.y + r.height).div_ceil(TILE) {
                    for tx in r.x / TILE..(r.x + r.width).div_ceil(TILE) {
                        let i = ty * tw + tx;
                        if !dirty[i] && self.tile_differs(tx, ty) {
                            dirty[i] = true;
                        }
                    }
                }
            }
        }
        let mut copy = None;
        if !key && dirty.iter().filter(|d| **d).count() >= SCROLL_MIN_TILES {
            if let Some((dy, band)) = self.find_scroll(&dirty, tw) {
                self.apply_copy(dy, band);
                self.copy_coarse(dy, band, tw);
                copy = Some((dy, band));
                for ty in 0..th {
                    for tx in 0..tw {
                        let i = ty * tw + tx;
                        if dirty[i] {
                            dirty[i] = self.tile_differs(tx, ty);
                        }
                    }
                }
            }
        }

        // A region that keeps changing and was sent as JPEG lately (a video) goes as JPEG only, without palette
        // attempts and without the cache, until it calms down (spike 9.10d, job-4lj.123: its flat tiles went as
        // palettes and every block as a cache entry, 43 % of its bytes for nothing). Text that changes in every
        // update (a scroll's new lines, a terminal) is not taken for a video unless it went as JPEG anyway. When the
        // region is still, its last picture stays as the JPEG sent, as for any rectangle of many colours: it is not
        // sent again losslessly.
        let mut moving = vec![false; tw * th];
        if key {
            self.history.iter_mut().for_each(|h| *h = 0);
            self.lossy.iter_mut().for_each(|l| *l = 0);
        } else {
            for (i, d) in dirty.iter().enumerate() {
                self.history[i] = (self.history[i] << 1) | u8::from(*d);
                self.lossy[i] = self.lossy[i].saturating_sub(1);
                moving[i] = self.history[i].count_ones() >= MOTION_UPDATES;
            }
        }
        let mut video: Vec<Rect> = Vec::new();
        let mut in_video = vec![false; tw * th];
        if moving.iter().any(|m| *m) {
            // A video is a rectangle on the screen, but its still parts (a dark background) do not move: the region is
            // the bounding box of a group of moving tiles that fills at least half of it.
            for (r, marked) in groups_of(&moving, tw, th, self.width, self.height) {
                let tiles: Vec<usize> = tiles_of(r, tw).collect();
                if marked * 2 < tiles.len() {
                    continue;
                }
                let lossy = tiles.iter().filter(|i| self.lossy[**i] > 0).count();
                if lossy * MOTION_LOSSY_SHARE < tiles.len() || !tiles.iter().any(|i| dirty[*i]) {
                    continue;
                }
                for i in tiles {
                    dirty[i] = false;
                    in_video[i] = true;
                }
                video.push(r);
            }
        }
        // The tiles the window holds coarser than this update's quality are sent again (job-4lj.131): the picture
        // sharpens once the link allows a better level, also where nothing changed. A JPEG's tiles are not: they
        // sharpen when the source changes there, as before.
        if !key {
            for (i, c) in self.coarse.iter().enumerate() {
                if *c > step && !in_video[i] {
                    dirty[i] = true;
                }
            }
        }

        // The cache: a changed block the window holds is a reference; the others are kept after this update.
        let (bw, bh) = (self.width / BLOCK, self.height / BLOCK);
        let per = BLOCK / TILE;
        let mut refs: Vec<(u16, usize, usize)> = Vec::new();
        let mut keep: Vec<(usize, usize, u128)> = Vec::new();
        let mut keeping: HashSet<u128> = HashSet::new();
        for by in 0..bh {
            for bx in 0..bw {
                let tiles = || (0..per).flat_map(move |j| (0..per).map(move |i| (by * per + j) * tw + bx * per + i));
                // A block that touches a video is neither referenced nor kept: the window holds a JPEG's
                // approximation there, and it would change again in the next update.
                if !tiles().any(|i| dirty[i]) || tiles().any(|i| in_video[i]) {
                    continue;
                }
                let hash = self.block_hash(bx, by);
                // A block kept coarser than this update's quality allows is sent again, and kept again as sent.
                match self.cache.get(hash).filter(|slot| self.cache.coarse(*slot) <= step) {
                    Some(slot) => {
                        refs.push((slot, bx * BLOCK, by * BLOCK));
                        let coarse = self.cache.coarse(slot);
                        for i in tiles() {
                            dirty[i] = false;
                            self.coarse[i] = coarse;
                        }
                        if self.cache.stale(slot) && keeping.insert(hash) {
                            keep.push((bx, by, hash));
                        }
                    }
                    None => {
                        if keeping.insert(hash) {
                            keep.push((bx, by, hash));
                        }
                    }
                }
            }
        }

        let mut out = Encoded { key, ..Encoded::default() };
        let mut bodies: Vec<(Header, Vec<u8>)> = Vec::new();
        let desktop = self.size();
        let header = |format: u8, x: usize, y: usize, w: usize, h: usize| Header { format, flags: 0, x: x as u16, y: y as u16, width: w as u16, height: h as u16, desktop, seq: 0 };
        if let Some((dy, band)) = copy {
            let mut p = Vec::with_capacity(4);
            p.extend_from_slice(&(band.x as u16).to_le_bytes());
            p.extend_from_slice(&((band.y as isize - dy) as u16).to_le_bytes());
            bodies.push((header(FORMAT_COPY, band.x, band.y, band.width, band.height), p));
        }
        if !refs.is_empty() {
            let mut p = Vec::with_capacity(refs.len() * 6);
            for (slot, x, y) in &refs {
                for v in [*slot, *x as u16, *y as u16] {
                    p.extend_from_slice(&v.to_le_bytes());
                }
            }
            bodies.push((header(FORMAT_REF, 0, 0, 0, 0), p));
        }
        let mut areas: Vec<Area> = video.into_iter().map(|r| self.many_colours(r, quality)).collect();
        for r in rects_of(&dirty, tw, th, self.width, self.height) {
            areas.extend(self.encode_area(r, quality));
        }
        for Area { rect: r, format, body, coarse } in areas {
            for i in tiles_of(r, tw) {
                if format == FORMAT_JPEG {
                    self.lossy[i] = LOSSY_UPDATES;
                }
                self.coarse[i] = if coarse { step } else { 0 };
            }
            bodies.push((header(format, r.x, r.y, r.width, r.height), body));
        }
        if !keep.is_empty() {
            let mut runs: Vec<[u16; 4]> = Vec::new();
            for (bx, by, hash) in keep {
                let coarse = (0..per).flat_map(|j| (0..per).map(move |i| (by * per + j) * tw + bx * per + i)).map(|i| self.coarse[i]).max().unwrap_or(0);
                let slot = self.cache.put(hash, coarse);
                let (x, y) = ((bx * BLOCK) as u16, (by * BLOCK) as u16);
                match runs.last_mut() {
                    Some(r) if r[2] == y && usize::from(r[1]) + usize::from(r[3]) * BLOCK == usize::from(x) && usize::from(r[0]) + usize::from(r[3]) == usize::from(slot) => r[3] += 1,
                    _ => runs.push([slot, x, y, 1]),
                }
            }
            let mut p = Vec::with_capacity(runs.len() * 8);
            for r in runs {
                for v in r {
                    p.extend_from_slice(&v.to_le_bytes());
                }
            }
            bodies.push((header(FORMAT_STORE, 0, 0, 0, 0), p));
        }

        let n = bodies.len();
        for (i, (mut h, body)) in bodies.into_iter().enumerate() {
            if i == 0 && key {
                h.flags |= FLAG_KEY;
            }
            if i + 1 == n {
                h.flags |= FLAG_LAST;
            }
            if n == 1 && h.whole_picture() {
                // The link may let it replace messages still waiting, whose cache stores the window then never
                // makes: it is a key, and the cache starts again after it.
                h.flags |= FLAG_KEY;
                self.cache.clear();
                out.key = true;
            }
            h.seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let mut m = Vec::with_capacity(HEADER + body.len());
            m.extend_from_slice(&h.bytes());
            m.extend_from_slice(&body);
            out.bytes += m.len();
            match h.format {
                FORMAT_JPEG => out.jpeg_bytes += m.len(),
                FORMAT_PALETTE => out.palette_bytes += m.len(),
                _ => {}
            }
            out.messages.push(m);
        }

        // The window's picture is the source's now.
        if key {
            self.prev.copy_from_slice(&self.cur);
        } else {
            for r in std::mem::take(&mut self.damage) {
                for row in r.y..r.y + r.height {
                    let at = (row * self.width + r.x) * 4;
                    self.prev[at..at + r.width * 4].copy_from_slice(&self.cur[at..at + r.width * 4]);
                }
            }
        }
        self.damage.clear();
        self.key = false;
        out
    }

    /// The bytes of row `y` from column `x0` to `x1` in a picture.
    fn row(&self, y: usize, x0: usize, x1: usize) -> std::ops::Range<usize> {
        let at = y * self.width * 4;
        at + x0 * 4..at + x1 * 4
    }

    fn tile_differs(&self, tx: usize, ty: usize) -> bool {
        let (x0, x1) = (tx * TILE, ((tx + 1) * TILE).min(self.width));
        (ty * TILE..((ty + 1) * TILE).min(self.height)).any(|y| {
            let r = self.row(y, x0, x1);
            self.cur[r.clone()] != self.prev[r]
        })
    }

    /// One vertical move of the changed columns: the shift most changed rows agree on, and the largest band that the
    /// shift explains exactly (spike 9.10b, `scroll_shift` and `copy_band`).
    ///
    /// The spike hashed whole rows over the tile-aligned changed columns. A scrolled window that does not start on a
    /// tile column then brings static pixels into every row (a gradient wallpaper, a window frame), and no row equals
    /// its shifted source (spike 9.10d, job-4lj.122). So the rows are hashed only over the pixel columns that really
    /// changed and, when that does not give a move, over their middle half (it leaves out a scrollbar or a ruler at the
    /// sides); the band's rows are found over each of those column ranges and then widened, column by column, as far
    /// as every row of the band still equals its source. The larger band is copied.
    fn find_scroll(&self, dirty: &[bool], tw: usize) -> Option<(isize, Rect)> {
        let th = self.height.div_ceil(TILE);
        let cols: Vec<usize> = (0..tw).filter(|tx| dirty.iter().skip(*tx).step_by(tw).any(|d| *d)).collect();
        let (c0, c1) = (*cols.first()?, *cols.last()?);
        let x0 = c0 * TILE;
        let x1 = ((c1 + 1) * TILE).min(self.width);
        let xa = (0..th).filter(|ty| dirty[ty * tw + c0]).filter_map(|ty| self.changed_columns(c0, ty)).map(|c| c.0).min()?;
        let xb = (0..th).filter(|ty| dirty[ty * tw + c1]).filter_map(|ty| self.changed_columns(c1, ty)).map(|c| c.1).max()?;
        let w = xb.saturating_sub(xa);
        let mut ranges = vec![(xa, xb)];
        if w >= 4 * TILE {
            ranges.push((xa + w / 4, xb - w / 4));
        }
        let dy = ranges.iter().find_map(|&(a, b)| self.vote(a, b))?;
        // The band is chosen by what it saves: the changed tiles it leaves equal to the source (its area alone would
        // prefer a taller band that misses a few columns, and a missed column keeps a whole column of tiles changed).
        // The bands are tried from the whole span of the changed tiles (the spike's band) to the middle half, and a
        // later one wins only when it saves clearly more: on the recorded X11 scroll the middle half's band saved 2 %
        // more tiles than the whole span's, but left them as a strip of narrow rectangles that cost more bytes.
        ranges.insert(0, (x0, x1));
        let changed = dirty.iter().filter(|d| **d).count();
        let mut best: Option<(usize, Rect)> = None;
        for &(a, b) in &ranges {
            // No later band can save an eighth more: the work is not done.
            if best.is_some_and(|(m, _)| m * 9 >= changed * 8) {
                break;
            }
            let Some(r) = self.band(dy, a, b, x0, x1).filter(|r| r.width >= COPY_MIN_COLUMNS) else { continue };
            let n = self.cleaned(dirty, tw, dy, r);
            if best.is_none_or(|(m, _)| n * 8 > m * 9) {
                best = Some((n, r));
            }
        }
        best.filter(|(n, _)| *n > 0).map(|(_, r)| (dy, r))
    }

    /// The changed tiles that a copy of `band` from `dy` rows away would leave equal to the source.
    fn cleaned(&self, dirty: &[bool], tw: usize, dy: isize, band: Rect) -> usize {
        let (bx0, bx1) = (band.x, band.x + band.width);
        let mut n = 0;
        for ty in band.y / TILE..(band.y + band.height).div_ceil(TILE) {
            for tx in bx0 / TILE..bx1.div_ceil(TILE) {
                if !dirty[ty * tw + tx] {
                    continue;
                }
                let (x0, x1) = (tx * TILE, ((tx + 1) * TILE).min(self.width));
                let (m0, m1) = (x0.max(bx0), x1.min(bx1));
                let equal = (ty * TILE..((ty + 1) * TILE).min(self.height)).all(|y| {
                    let same = |a: usize, b: usize, from: usize| a >= b || self.cur[self.row(y, a, b)] == self.prev[self.row(from, a, b)];
                    let from = if (band.y..band.y + band.height).contains(&y) { (y as isize - dy) as usize } else { y };
                    same(x0, m0, y) && same(m0, m1, from) && same(m1, x1, y)
                });
                n += usize::from(equal);
            }
        }
        n
    }

    /// The first changed column and the one after the last changed column of a tile.
    fn changed_columns(&self, tx: usize, ty: usize) -> Option<(usize, usize)> {
        let (x0, x1) = (tx * TILE, ((tx + 1) * TILE).min(self.width));
        let mut out: Option<(usize, usize)> = None;
        for y in ty * TILE..((ty + 1) * TILE).min(self.height) {
            let r = self.row(y, x0, x1);
            let (c, p) = (&self.cur[r.clone()], &self.prev[r]);
            let differs = |i: &usize| c[i * 4..i * 4 + 4] != p[i * 4..i * 4 + 4];
            let Some(first) = (0..x1 - x0).find(differs) else { continue };
            let last = (0..x1 - x0).rev().find(differs).unwrap_or(first);
            out = Some(match out {
                Some((a, b)) => (a.min(x0 + first), b.max(x0 + last + 1)),
                None => (x0 + first, x0 + last + 1),
            });
        }
        out
    }

    /// The vertical move most changed rows of columns `x0..x1` agree on, from row hashes.
    fn vote(&self, x0: usize, x1: usize) -> Option<isize> {
        let hash_rows = |buf: &[u8]| (0..self.height).map(|y| row_hash(&buf[self.row(y, x0, x1)])).collect::<Vec<u64>>();
        let (ph, ch) = (hash_rows(&self.prev), hash_rows(&self.cur));
        let mut at: HashMap<u64, Vec<usize>> = HashMap::new();
        for (y, h) in ph.iter().enumerate() {
            let v = at.entry(*h).or_default();
            if v.len() <= SCROLL_MAX_REPEATS {
                v.push(y);
            }
        }
        let h = self.height as isize;
        let mut votes = vec![0u32; 2 * self.height + 1];
        for (y, c) in ch.iter().enumerate() {
            if *c == ph[y] {
                continue;
            }
            let Some(ys) = at.get(c) else { continue };
            if ys.len() > SCROLL_MAX_REPEATS {
                continue;
            }
            for yp in ys {
                votes[(y as isize - *yp as isize + h) as usize] += 1;
            }
        }
        let (best, v) = votes.iter().enumerate().filter(|(i, _)| *i as isize != h).max_by_key(|(_, v)| **v)?;
        (*v >= SCROLL_MIN_VOTES).then_some(best as isize - h)
    }

    /// The longest run of rows whose columns `a..b` equal their source `dy` rows away, widened within `x0..x1` as far
    /// as every row of the run equals its source; `None` when it has fewer than [`COPY_MIN_ROWS`] rows.
    fn band(&self, dy: isize, a: usize, b: usize, x0: usize, x1: usize) -> Option<Rect> {
        let h = self.height as isize;
        let (mut run, mut found): (Option<(usize, usize)>, Option<(usize, usize)>) = (None, None);
        for y in dy.max(0) as usize..(h + dy.min(0)) as usize {
            let src = (y as isize - dy) as usize;
            if self.cur[self.row(y, a, b)] == self.prev[self.row(src, a, b)] {
                let r = match run {
                    Some((s, _)) => (s, y + 1),
                    None => (y, y + 1),
                };
                run = Some(r);
                if found.is_none_or(|f| r.1 - r.0 > f.1 - f.0) {
                    found = Some(r);
                }
            } else {
                run = None;
            }
        }
        let (y0, y1) = found?;
        if y1 - y0 < COPY_MIN_ROWS {
            return None;
        }
        let column_moves = |x: usize| (y0..y1).all(|y| {
            let (at, from) = ((y * self.width + x) * 4, (((y as isize - dy) as usize) * self.width + x) * 4);
            self.cur[at..at + 4] == self.prev[from..from + 4]
        });
        let (mut left, mut right) = (a, b);
        while left > x0 && column_moves(left - 1) {
            left -= 1;
        }
        while right < x1 && column_moves(right) {
            right += 1;
        }
        Some(Rect { x: left, y: y0, width: right - left, height: y1 - y0 })
    }

    /// The window's copy, made on the picture it holds.
    fn apply_copy(&mut self, dy: isize, band: Rect) {
        let rows: Box<dyn Iterator<Item = usize>> = if dy > 0 { Box::new((band.y..band.y + band.height).rev()) } else { Box::new(band.y..band.y + band.height) };
        for y in rows {
            let src = self.row((y as isize - dy) as usize, band.x, band.x + band.width);
            let dst = self.row(y, band.x, band.x + band.width).start;
            self.prev.copy_within(src, dst);
        }
    }

    /// The window's coarse tiles move with a copy: a tile the band covers is as coarse as the most of the tiles its
    /// rows come from, and of itself where the band covers it only in part.
    fn copy_coarse(&mut self, dy: isize, band: Rect, tw: usize) {
        if self.coarse.iter().all(|c| *c == 0) {
            return;
        }
        let old = self.coarse.clone();
        let (x0, x1, y0, y1) = (band.x, band.x + band.width, band.y, band.y + band.height);
        for ty in y0 / TILE..y1.div_ceil(TILE) {
            let (r0, r1) = ((ty * TILE).max(y0), ((ty + 1) * TILE).min(y1).min(self.height));
            let (s0, s1) = ((r0 as isize - dy) as usize / TILE, ((r1 as isize - dy) as usize - 1) / TILE);
            for tx in x0 / TILE..x1.div_ceil(TILE) {
                let whole = r0 == ty * TILE && r1 == ((ty + 1) * TILE).min(self.height) && x0 <= tx * TILE && ((tx + 1) * TILE).min(self.width) <= x1;
                let from = (s0..=s1).map(|sy| old[sy * tw + tx]).max().unwrap_or(0);
                let i = ty * tw + tx;
                self.coarse[i] = if whole { from } else { from.max(old[i]) };
            }
        }
    }

    fn block_hash(&self, bx: usize, by: usize) -> u128 {
        let mut s = siphasher::sip128::SipHasher13::new_with_keys(0x7061_7274_6e65_7269, 0x7420_7069_6374_7572);
        for y in by * BLOCK..(by + 1) * BLOCK {
            s.write(&self.cur[self.row(y, bx * BLOCK, (bx + 1) * BLOCK)]);
        }
        siphasher::sip128::Hasher128::finish128(&s).as_u128()
    }

    /// The rectangle's pixels of the source, rows packed.
    fn pixels(&self, r: Rect) -> Vec<u8> {
        let mut px = Vec::with_capacity(r.width * r.height * 4);
        for y in r.y..r.y + r.height {
            px.extend_from_slice(&self.cur[self.row(y, r.x, r.x + r.width)]);
        }
        px
    }

    /// A changed rectangle (on the tile grid) as messages: a palette when it has at most 256 colours. Otherwise the
    /// choice is made per tile (spike 9.10d, recommendation 3; job-4lj.125): a tile of many colours, or of many colours
    /// none of which dominates, is a photo's or a video's ([`Encoder::picture_tile`]); the others are text and flat
    /// colours. The photo tiles go as JPEG and the others as palettes ([`Encoder::few_colours`]), each kind joined into
    /// rectangles as the changed tiles are. Before, a band of
    /// 64 rows was cut in cells of 128 columns and a cell of more than 256 colours went as JPEG whole: a cell of
    /// subpixel text has more (its tiles have 30-128 each), so the new lines of a scroll on a themed desktop went as
    /// JPEG, 69 % of its bytes.
    fn encode_area(&self, r: Rect, quality: u8) -> Vec<Area> {
        let px = self.pixels(r);
        if let Some(p) = Indexed::of(&px) {
            return vec![palette(r, &px, p, coarseness(quality))];
        }
        let (tw, th) = (r.width.div_ceil(TILE), r.height.div_ceil(TILE));
        let mut many = vec![false; tw * th];
        for ty in 0..th {
            for tx in 0..tw {
                let (x, y) = (r.x + tx * TILE, r.y + ty * TILE);
                let t = Rect { x, y, width: TILE.min(r.x + r.width - x), height: TILE.min(r.y + r.height - y) };
                many[ty * tw + tx] = self.picture_tile(t);
            }
        }
        // A picture's tiles of few colours (a video's dark parts) would split it into many small JPEGs, each with its
        // tables (about 600 bytes): a group of picture tiles that fills at least half of its bounding box is one JPEG
        // of the box, as a video region is.
        for (g, marked) in groups_of(&many, tw, th, r.width, r.height) {
            let tiles: Vec<usize> = tiles_of(g, tw).collect();
            if marked * 2 >= tiles.len() {
                tiles.into_iter().for_each(|i| many[i] = true);
            }
        }
        let at = |q: Rect| Rect { x: r.x + q.x, y: r.y + q.y, ..q };
        let mut out: Vec<Area> = rects_of(&many, tw, th, r.width, r.height).into_iter().map(|q| self.many_colours(at(q), quality)).collect();
        let few: Vec<bool> = many.iter().map(|m| !m).collect();
        for q in rects_of(&few, tw, th, r.width, r.height) {
            out.extend(self.few_colours(at(q), quality));
        }
        out
    }

    /// A rectangle of tiles of few colours as palettes: one when it has at most 256 colours, otherwise one per band of
    /// [`BAND`] rows, exact when the band has at most 256 colours and reduced to 256 when it has more
    /// ([`Indexed::reduced`]).
    ///
    /// Measured on the themed line scroll (job-4lj.125), a band of subpixel text 1104 x 64 pixels with 704-761 colours:
    /// JPEG at quality 65 7.8 KB; exact palettes over runs of the tiles that one palette holds (13 runs) 15.6 KB, so
    /// the scene cost 62 % more than with JPEG; a reduced palette 4.3-5.8 KB, with 1-3 % of the pixels off by 0.03-0.07
    /// on average per channel (at most about 30, at the glyphs' edges), where JPEG blurs every glyph. The window keeps the
    /// reduced picture until the source changes there, as it keeps a JPEG's. A band in which the reduction would change
    /// more than one pixel in [`REDUCED_OFF_SHARE`] goes as JPEG.
    fn few_colours(&self, r: Rect, quality: u8) -> Vec<Area> {
        let step = coarseness(quality);
        let px = self.pixels(r);
        if let Some(p) = Indexed::of(&px) {
            return vec![palette(r, &px, p, step)];
        }
        (r.y..r.y + r.height)
            .step_by(BAND)
            .map(|y| {
                let band = Rect { x: r.x, y, width: r.width, height: BAND.min(r.y + r.height - y) };
                let px = self.pixels(band);
                if let Some(p) = Indexed::of(&px) {
                    return palette(band, &px, p, step);
                }
                let (p, off) = Indexed::reduced(&px);
                // A band in which the reduction would change many pixels is a picture's (the dark parts of a video
                // have as few colours a tile as text, 65-128): JPEG, which also marks it for the video detection.
                if off * REDUCED_OFF_SHARE > px.len() / 4 {
                    return self.many_colours(band, quality);
                }
                palette(band, &px, p, step)
            })
            .collect()
    }

    /// A tile is a picture's (a photo, a video) when it has more than [`TILE_FEW`] colours, or more than
    /// [`TILE_FLAT`] of which the 4 most frequent cover less than half of it. Measured on the recorded scenes
    /// (job-4lj.125), changed tiles of 9-128 colours: in the themed desktop's text (subpixel) the 4 most frequent colours
    /// cover at least 54 % of a tile (the background and the text's main shades); in the video 44 % of such tiles have
    /// less than half (its dark parts), and as palettes the video's first updates, before it counts as a video, cost
    /// three times as much as JPEG.
    fn picture_tile(&self, r: Rect) -> bool {
        let mut counts: HashMap<u32, u16, Colour> = HashMap::with_capacity_and_hasher(TILE_FEW + 1, Colour::default());
        for y in r.y..r.y + r.height {
            for p in self.cur[self.row(y, r.x, r.x + r.width)].chunks_exact(4) {
                *counts.entry(u32::from_le_bytes([p[0], p[1], p[2], 0])).or_default() += 1;
                if counts.len() > TILE_FEW {
                    return true;
                }
            }
        }
        if counts.len() <= TILE_FLAT {
            return false;
        }
        let mut n: Vec<u16> = counts.into_values().collect();
        n.select_nth_unstable_by(3, |a, b| b.cmp(a));
        let top: usize = n[..4].iter().map(|v| usize::from(*v)).sum();
        top * 2 < r.width * r.height
    }

    /// A rectangle of more than 256 colours as a JPEG.
    fn many_colours(&self, r: Rect, quality: u8) -> Area {
        let px = self.pixels(r);
        let mut jpeg = Vec::with_capacity(px.len() / 16);
        match jpeg_encoder::Encoder::new(&mut jpeg, quality).encode(&px, r.width as u16, r.height as u16, jpeg_encoder::ColorType::Rgba) {
            Ok(()) => Area { rect: r, format: FORMAT_JPEG, body: jpeg, coarse: false },
            // Not expected (the library checks only the size, which a desktop's rectangle meets): the rectangle goes
            // at the lowest quality the library takes.
            Err(_) => {
                let mut jpeg = Vec::new();
                let _ = jpeg_encoder::Encoder::new(&mut jpeg, 1).encode(&px, r.width as u16, r.height as u16, jpeg_encoder::ColorType::Rgba);
                Area { rect: r, format: FORMAT_JPEG, body: jpeg, coarse: false }
            }
        }
    }
}

/// A rectangle as one message's payload.
struct Area {
    rect: Rect,
    format: u8,
    body: Vec<u8>,
    /// The window's picture there will be coarser than the top levels' ([`coarseness`]).
    coarse: bool,
}

/// Pixels as a palette at a coarseness step: `top` is their palette at the top levels (exact, or reduced to 256
/// colours). At a coarse step close colours are merged ([`Indexed::merged`]), which makes the indices repeat more and
/// deflate smaller; the area is coarse when that changed a pixel's colour.
fn palette(rect: Rect, px: &[u8], top: Indexed, step: u8) -> Area {
    if step == 0 {
        return Area { rect, format: FORMAT_PALETTE, body: top.payload(deflate_level(0)), coarse: false };
    }
    let merged = Indexed::merged(px, TOLERANCE[usize::from(step.min(2))]);
    let coarse = merged.differs(&top);
    let p = if coarse { merged } else { top };
    Area { rect, format: FORMAT_PALETTE, body: p.payload(deflate_level(step)), coarse }
}

/// The rows of a band of tiles of few colours that has one palette when the whole rectangle needs more than one.
const BAND: usize = 2 * BLOCK;
/// A tile of at most this many colours goes as a palette. Measured on the recorded scenes (job-4lj.125): a changed tile
/// of text has at most 64 colours on plain X11 and at most 128 with subpixel text on the themed desktop; 43 % of a
/// video's tiles have more.
const TILE_FEW: usize = 128;
/// A tile of at most this many colours goes as a palette whatever their spread (a gradient's tile has a colour a row).
const TILE_FLAT: usize = 32;
/// A band of more than 256 colours goes as a reduced palette when at most one pixel in this many changes colour, as JPEG
/// otherwise. On the themed scroll's text 1-3 % of the pixels change.
const REDUCED_OFF_SHARE: usize = 10;

/// The hash of the colour maps: a colour is one `u32`, and the default hasher (SipHash) made counting the colours of
/// a band the largest part of the encode time.
type Colour = std::hash::BuildHasherDefault<ColourHasher>;

#[derive(Default)]
struct ColourHasher(u64);

impl Hasher for ColourHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.0 = (self.0 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn write_u32(&mut self, v: u32) {
        // A multiply spreads the colour into the high bits; the table's index is taken from the low bits, which alone
        // would depend only on the colour's low byte, so the high half is folded into them.
        let x = u64::from(v).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = x ^ (x >> 32);
    }
}

/// A fast hash of a row of pixels: a collision only costs a vote, since the band is compared exactly.
fn row_hash(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut chunks = b.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes(c.try_into().expect("8 bytes"));
        h = (h ^ w).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29);
    }
    for (i, v) in chunks.remainder().iter().enumerate() {
        h = (h ^ (u64::from(*v) << (i * 8))).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29);
    }
    h
}

/// The indices of the tiles a rectangle touches.
fn tiles_of(r: Rect, tw: usize) -> impl Iterator<Item = usize> {
    (r.y / TILE..(r.y + r.height).div_ceil(TILE)).flat_map(move |ty| (r.x / TILE..(r.x + r.width).div_ceil(TILE)).map(move |tx| ty * tw + tx))
}

/// The groups of marked tiles that touch, also diagonally: each group's bounding rectangle and its marked tiles.
fn groups_of(mask: &[bool], tw: usize, th: usize, width: usize, height: usize) -> Vec<(Rect, usize)> {
    let mut seen = vec![false; mask.len()];
    let mut out = Vec::new();
    let mut stack = Vec::new();
    for start in 0..mask.len() {
        if !mask[start] || seen[start] {
            continue;
        }
        seen[start] = true;
        stack.push(start);
        let (mut x0, mut y0, mut x1, mut y1, mut n) = (tw, th, 0, 0, 0);
        while let Some(i) = stack.pop() {
            let (tx, ty) = (i % tw, i / tw);
            (x0, y0, x1, y1, n) = (x0.min(tx), y0.min(ty), x1.max(tx + 1), y1.max(ty + 1), n + 1);
            for ny in ty.saturating_sub(1)..(ty + 2).min(th) {
                for nx in tx.saturating_sub(1)..(tx + 2).min(tw) {
                    let j = ny * tw + nx;
                    if mask[j] && !seen[j] {
                        seen[j] = true;
                        stack.push(j);
                    }
                }
            }
        }
        let (px, py) = (x0 * TILE, y0 * TILE);
        out.push((Rect { x: px, y: py, width: ((x1 - x0) * TILE).min(width - px), height: ((y1 - y0) * TILE).min(height - py) }, n));
    }
    out
}

/// The changed tiles as rectangles: runs of a tile row, joined downwards while the run below has the same span (the
/// 9.0c capture's way, `capture.rs`).
fn rects_of(dirty: &[bool], tw: usize, th: usize, width: usize, height: usize) -> Vec<Rect> {
    // In tiles: x, y, width, height.
    let mut rects: Vec<[usize; 4]> = Vec::new();
    let mut open: HashMap<(usize, usize), usize> = HashMap::new();
    for ty in 0..th {
        let mut tx = 0;
        let mut next_open = HashMap::new();
        while tx < tw {
            if !dirty[ty * tw + tx] {
                tx += 1;
                continue;
            }
            let s = tx;
            while tx < tw && dirty[ty * tw + tx] {
                tx += 1;
            }
            let i = match open.get(&(s, tx - s)) {
                Some(i) => {
                    rects[*i][3] += 1;
                    *i
                }
                None => {
                    rects.push([s, ty, tx - s, 1]);
                    rects.len() - 1
                }
            };
            next_open.insert((s, tx - s), i);
        }
        open = next_open;
    }
    rects
        .into_iter()
        .map(|[x, y, w, h]| {
            let (px, py) = (x * TILE, y * TILE);
            Rect { x: px, y: py, width: (w * TILE).min(width - px), height: (h * TILE).min(height - py) }
        })
        .collect()
}

/// Pixels as a palette and one index a pixel.
struct Indexed {
    colours: Vec<[u8; 3]>,
    indices: Vec<u8>,
}

impl Indexed {
    /// `None` above [`PALETTE_MAX`] colours.
    fn of(px: &[u8]) -> Option<Indexed> {
        // Open addressing on the colour; 0 marks an empty place (a colour is kept with its top byte set).
        const SIZE: usize = 1024;
        let mut table = [0u32; SIZE];
        let mut at = [0u8; SIZE];
        let mut colours: Vec<[u8; 3]> = Vec::new();
        let mut indices = Vec::with_capacity(px.len() / 4);
        let (mut last, mut last_i) = (0u32, 0u8);
        for p in px.chunks_exact(4) {
            let c = u32::from_le_bytes([p[0], p[1], p[2], 0]) | 0xFF00_0000;
            if c != last {
                let mut slot = (c.wrapping_mul(0x9E37_79B1) >> 22) as usize;
                loop {
                    if table[slot] == c {
                        last_i = at[slot];
                        break;
                    }
                    if table[slot] == 0 {
                        if colours.len() == PALETTE_MAX {
                            return None;
                        }
                        table[slot] = c;
                        at[slot] = colours.len() as u8;
                        last_i = colours.len() as u8;
                        colours.push([p[0], p[1], p[2]]);
                        break;
                    }
                    slot = (slot + 1) % SIZE;
                }
                last = c;
            }
            indices.push(last_i);
        }
        if colours.is_empty() {
            return None;
        }
        Some(Indexed { colours, indices })
    }

    /// Pixels of more than [`PALETTE_MAX`] colours as a palette of their most frequent colours, each other colour
    /// drawn as the nearest of them (squared RGB distance). Text of few colours a tile (subpixel antialiasing) has its
    /// background, its foreground and its common shades among them, so few pixels change, and little. Also the number
    /// of pixels drawn in another colour.
    fn reduced(px: &[u8]) -> (Indexed, usize) {
        let key = |p: &[u8]| u32::from_le_bytes([p[0], p[1], p[2], 0]);
        let mut counts: HashMap<u32, u32, Colour> = HashMap::default();
        for p in px.chunks_exact(4) {
            *counts.entry(key(p)).or_default() += 1;
        }
        let mut by_count: Vec<(u32, u32)> = counts.iter().map(|(c, n)| (*c, *n)).collect();
        // The colour breaks ties, so the same pixels give the same palette.
        by_count.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let colours: Vec<[u8; 3]> = by_count.iter().take(PALETTE_MAX).map(|(c, _)| { let b = c.to_le_bytes(); [b[0], b[1], b[2]] }).collect();
        let mut index: HashMap<u32, u8, Colour> = colours.iter().enumerate().map(|(i, c)| (u32::from_le_bytes([c[0], c[1], c[2], 0]), i as u8)).collect();
        for (c, _) in by_count.iter().skip(PALETTE_MAX) {
            let b = c.to_le_bytes();
            let d = |k: &[u8; 3]| (0..3).map(|i| (i32::from(k[i]) - i32::from(b[i])).pow(2)).sum::<i32>();
            let (near, _) = colours.iter().enumerate().min_by_key(|(_, k)| d(k)).expect("a full palette");
            index.insert(*c, near as u8);
        }
        let off = by_count.iter().skip(PALETTE_MAX).map(|(_, n)| *n as usize).sum();
        let indices = px.chunks_exact(4).map(|p| index[&key(p)]).collect();
        (Indexed { colours, indices }, off)
    }

    /// Pixels as a palette in which each colour within `tolerance` in every channel of a more frequent colour of the
    /// palette is drawn as that one (the most frequent colours stay exact: a background, a text's foreground); past
    /// [`PALETTE_MAX`] colours each further colour is drawn as the nearest.
    fn merged(px: &[u8], tolerance: u8) -> Indexed {
        let key = |p: &[u8]| u32::from_le_bytes([p[0], p[1], p[2], 0]);
        let mut counts: HashMap<u32, u32, Colour> = HashMap::default();
        for p in px.chunks_exact(4) {
            *counts.entry(key(p)).or_default() += 1;
        }
        let mut by_count: Vec<(u32, u32)> = counts.into_iter().collect();
        by_count.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut colours: Vec<[u8; 3]> = Vec::new();
        let mut index: HashMap<u32, u8, Colour> = HashMap::with_capacity_and_hasher(by_count.len(), Colour::default());
        for (c, _) in by_count {
            let b = c.to_le_bytes();
            let near = colours.iter().enumerate().map(|(i, k)| (i, (0..3).map(|j| k[j].abs_diff(b[j])).max().unwrap_or(0))).min_by_key(|(_, d)| *d);
            match near {
                Some((i, d)) if d <= tolerance || colours.len() == PALETTE_MAX => {
                    index.insert(c, i as u8);
                }
                _ => {
                    index.insert(c, colours.len() as u8);
                    colours.push([b[0], b[1], b[2]]);
                }
            }
        }
        let indices = px.chunks_exact(4).map(|p| index[&key(p)]).collect();
        Indexed { colours, indices }
    }

    /// Some pixel has another colour in the two palettes of the same pixels.
    fn differs(&self, other: &Indexed) -> bool {
        self.indices.iter().zip(&other.indices).any(|(a, b)| self.colours[usize::from(*a)] != other.colours[usize::from(*b)])
    }

    /// The payload of [`FORMAT_PALETTE`].
    fn payload(&self, level: flate2::Compression) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.colours.len() * 3 + self.indices.len() / 8);
        out.push((self.colours.len() - 1) as u8);
        for c in &self.colours {
            out.extend_from_slice(c);
        }
        let mut z = flate2::write::ZlibEncoder::new(out, level);
        // Writing to a vector does not fail.
        z.write_all(&self.indices).expect("writes to memory");
        z.finish().expect("writes to memory")
    }
}

#[cfg(test)]
mod tests;
