// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `ClassedSealer` and `ClassedOpener`: the RPC channel's record framer (`RPC_CHANNEL.md`
//! section 4.4, RT-O20).
//!
//! Every record is padded to one of a table of size classes, and travels as
//! one byte naming its class, masked, then one AEAD ciphertext:
//!
//! ```text
//! masked ClassId (1) | ChaCha20-Poly1305( occupancy (2, LE) | payload | zero pad ) (class length + 16)
//! ```
//!
//! - **The class byte** is a [`ClassId`], an index into the [`ClassTable`],
//!   sent for every table, a one-row table included.
//! - **The mask** is the first byte of ChaCha20's keystream under the
//!   direction's header-protection key and this record's nonce, the nonce
//!   the record's AEAD uses. The header key is `HKDF(record key, label)`'s
//!   first output, derived again only when the direction's key epoch moves.
//! - **The associated data** is the one unmasked class byte, so a changed
//!   byte fails the tag.
//! - **The plaintext** is the 2-byte occupancy, little-endian like the nonce
//!   counter, then the payload, then zeros to the class's length. Occupancy
//!   0 is a valid record. A receiver refuses a record whose occupancy
//!   overruns its class or whose pad is not zero, so one payload has one
//!   encoding.
//! - **The progress record** is the one plaintext that carries no payload
//!   and is not occupancy 0: occupancy [`PROGRESS_OCCUPANCY`] in the
//!   smallest class, every byte after it zero (`RPC_CHANNEL.md` `RT-O38`).
//!   No payload has that occupancy, since no class holds that many bytes.
//!   It is its own outcome of opening ([`Record::Progress`]), read only
//!   where the caller says one may come ([`ClassedOpener::open_record`]).
//!
//! There are two types, one per direction (close-out F3, 2026-10-22): a
//! [`ClassedSealer`] over a [`SendDirection`] and a [`ClassedOpener`] over a
//! [`RecvDirection`], so a session cannot frame with its halves swapped.
//!
//! On the receiving side, a short read is truncation: nothing is spent and
//! the half stays usable. Every other error poisons: a class outside the
//! table, a failed tag, a malformed plaintext and a direction that cannot
//! advance. The poison is on the [`RecvDirection`] itself (close-out F5), so
//! a direction taken out of a refused opener and wrapped again refuses too.
//! A dead [`SendDirection`] refuses before the class or the length is
//! considered, the same way.
//!
//! What the mask removes is a cleartext class byte a middlebox could match.
//! It does not hide record sizes: a public set of lengths can still be cut
//! into records without keys.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use zeroize::Zeroizing;

use crate::aead::{nonce, HASH_LEN, TAG_LEN};
use crate::direction::{DirectionError, FramerReads, KeyEpoch, RecvDirection, SendDirection};

/// The label the header-protection key is derived under. Registered in
/// `CRYPTO_DOMAIN_REGISTRY.tsv`, mechanism 7. Read only by [`HeaderKey::mask`].
pub(crate) const RECORD_HEADER_DST: &[u8] = b"shekyl/noise-record-header-v1";

/// The masked class byte in front of every record.
pub const HEADER_LEN: usize = 1;

/// The occupancy at the front of every plaintext: how many payload bytes
/// follow, the rest being pad.
pub const OCCUPANCY_LEN: usize = 2;

/// The occupancy of a progress record (`RPC_CHANNEL.md` `RT-O38`): the
/// largest value the field holds. A payload's occupancy is at most
/// [`MAX_RECORD_PLAINTEXT`] less [`OCCUPANCY_LEN`], so this value and the
/// one below it name no payload. The one below it stays refused.
pub const PROGRESS_OCCUPANCY: u16 = u16::MAX;

/// The largest plaintext one record carries, occupancy included.
pub const MAX_RECORD_PLAINTEXT: usize = u16::MAX as usize;

/// The most rows a [`ClassTable`] holds: a [`ClassId`] is one byte.
pub const CLASS_TABLE_MAX: usize = 256;

/// An index into a [`ClassTable`]. Not a length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClassId(pub u8);

/// The plaintext lengths a direction's records are padded to, smallest
/// first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassTable {
    lengths: Vec<usize>,
}

/// Why a [`ClassTable`] was refused.
#[derive(Debug, Eq, PartialEq)]
pub enum ClassTableError {
    /// No rows, or more than [`CLASS_TABLE_MAX`].
    RowCount(usize),
    /// A row below [`OCCUPANCY_LEN`] or above [`MAX_RECORD_PLAINTEXT`].
    RowLength(usize),
    /// The rows are not strictly increasing. Each length has one class.
    Order,
}

impl ClassTable {
    /// A table of plaintext lengths, occupancy included, strictly
    /// increasing.
    ///
    /// # Errors
    ///
    /// [`ClassTableError`] when the table breaks one of the rules above.
    pub fn new(lengths: &[usize]) -> Result<Self, ClassTableError> {
        if lengths.is_empty() || lengths.len() > CLASS_TABLE_MAX {
            return Err(ClassTableError::RowCount(lengths.len()));
        }
        if let Some(&bad) = lengths
            .iter()
            .find(|&&l| !(OCCUPANCY_LEN..=MAX_RECORD_PLAINTEXT).contains(&l))
        {
            return Err(ClassTableError::RowLength(bad));
        }
        if lengths.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(ClassTableError::Order);
        }
        Ok(Self {
            lengths: lengths.to_vec(),
        })
    }

    /// How many classes the table has. At least one.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lengths.len()
    }

    /// Never true: a table has at least one row.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lengths.is_empty()
    }

    /// A class's plaintext length, occupancy included.
    #[must_use]
    pub fn plaintext_len(&self, class: ClassId) -> Option<usize> {
        self.lengths.get(usize::from(class.0)).copied()
    }

    /// The most payload a record of `class` carries.
    #[must_use]
    pub fn max_payload(&self, class: ClassId) -> Option<usize> {
        self.plaintext_len(class).map(|l| l - OCCUPANCY_LEN)
    }

    /// A record of `class` on the wire: the class byte, the ciphertext and
    /// the tag.
    #[must_use]
    pub fn wire_len(&self, class: ClassId) -> Option<usize> {
        self.plaintext_len(class).map(|l| HEADER_LEN + l + TAG_LEN)
    }

    /// The smallest class whose record carries `payload_len` bytes.
    #[must_use]
    pub fn smallest_for(&self, payload_len: usize) -> Option<ClassId> {
        let needed = payload_len.checked_add(OCCUPANCY_LEN)?;
        let index = self.lengths.iter().position(|&l| l >= needed)?;
        u8::try_from(index).ok().map(ClassId)
    }

    /// The smallest class: the first row, since the lengths increase.
    #[must_use]
    pub const fn smallest(&self) -> ClassId {
        ClassId(0)
    }

    /// The largest class.
    #[must_use]
    pub fn largest(&self) -> ClassId {
        // At most CLASS_TABLE_MAX rows, so the last index fits a byte.
        ClassId(u8::try_from(self.lengths.len() - 1).expect("at most 256 rows"))
    }
}

/// What [`ClassedSealer`] and [`ClassedOpener`] can fail at.
#[derive(Debug, Eq, PartialEq)]
pub enum ClassedError {
    /// Not a whole record yet. Nothing was spent; read more and try again.
    Truncated,
    /// A class outside the table, a failed tag, or a plaintext that is not
    /// one payload's encoding. The receiving direction is poisoned.
    Refused,
    /// A previous failure killed this direction; it frames nothing more.
    Poisoned,
    /// Sealing named a class the table does not have.
    UnknownClass,
    /// Sealing gave more payload than the class carries.
    PayloadTooLarge,
    /// The direction's nonce or key epoch cannot advance. The direction is
    /// dead.
    State,
}

impl std::fmt::Display for ClassedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            // One sentence each: the stream adapter puts this text under
            // the `io::Error` it returns, and a caller matches the variant.
            Self::Truncated => "the record is short of its length",
            Self::Refused => "the record was refused",
            Self::Poisoned => "the record half is poisoned",
            Self::UnknownClass => "the class is not in the table",
            Self::PayloadTooLarge => "the payload does not fit the class",
            Self::State => "the direction cannot advance",
        })
    }
}

impl std::error::Error for ClassedError {}

/// What opening a record can yield where a progress record may come
/// ([`ClassedOpener::open_record`]).
#[derive(Debug, Eq, PartialEq)]
pub enum Record {
    /// A payload, which may be empty.
    Data(Opened),
    /// A progress record: the sender is alive and has nothing to say yet.
    /// It carries nothing.
    Progress {
        /// How many wire bytes it took; the next record starts after them.
        consumed: usize,
    },
}

/// One opened record. Its `Debug` shows the payload's length, never its
/// bytes: they are channel plaintext.
#[derive(Eq, PartialEq)]
pub struct Opened {
    /// The payload, without the occupancy or the pad.
    pub payload: Vec<u8>,
    /// The class it was padded to.
    pub class: ClassId,
    /// How many wire bytes it took; the next record starts after them.
    pub consumed: usize,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .field("class", &self.class)
            .field("consumed", &self.consumed)
            .finish()
    }
}

/// The header-protection key, kept against the epoch of the record key it
/// was derived from.
struct HeaderKey {
    epoch: Option<KeyEpoch>,
    key: Zeroizing<[u8; HASH_LEN]>,
}

impl HeaderKey {
    fn new() -> Self {
        Self {
            epoch: None,
            key: Zeroizing::new([0u8; HASH_LEN]),
        }
    }

    /// The mask for `direction`'s next record. Derives the key again only
    /// when the epoch has moved.
    fn mask(&mut self, direction: &impl FramerReads) -> u8 {
        let (n, epoch) = direction.next();
        if self.epoch != Some(epoch) {
            self.key = direction.hkdf_from_record_key(RECORD_HEADER_DST);
            self.epoch = Some(epoch);
        }
        mask(&self.key, n)
    }
}

/// The first byte of ChaCha20's keystream under `key` and the record nonce
/// `n`, block counter 0.
fn mask(key: &[u8; HASH_LEN], n: u64) -> u8 {
    let mut cipher = ChaCha20::new(key.into(), &nonce(n));
    let mut byte = [0u8; 1];
    cipher.apply_keystream(&mut byte);
    byte[0]
}

impl From<DirectionError> for ClassedError {
    fn from(error: DirectionError) -> Self {
        match error {
            DirectionError::Decrypt => Self::Refused,
            DirectionError::State => Self::State,
            DirectionError::Poisoned => Self::Poisoned,
        }
    }
}

/// A direction that has already failed frames nothing more. Argument
/// checks come after this, so a dead half does not answer `UnknownClass`.
fn refuse_if_dead(dead: bool) -> Result<(), ClassedError> {
    if dead {
        Err(ClassedError::Poisoned)
    } else {
        Ok(())
    }
}

/// The class and the whole record length that `header` announces as the
/// next record. Spends nothing.
fn announced(
    direction: &impl FramerReads,
    table: &ClassTable,
    header_key: &mut HeaderKey,
    header: u8,
) -> Result<(ClassId, usize), ClassedError> {
    let class = ClassId(header ^ header_key.mask(direction));
    let len = table.wire_len(class).ok_or(ClassedError::Refused)?;
    Ok((class, len))
}

/// Open the next record in `wire`. Every error but `Truncated` is the
/// caller's to poison.
fn open_next(
    direction: &mut RecvDirection,
    table: &ClassTable,
    header_key: &mut HeaderKey,
    wire: &[u8],
) -> Result<Record, ClassedError> {
    let header = *wire.first().ok_or(ClassedError::Truncated)?;
    let (class, len) = announced(direction, table, header_key, header)?;
    let record = wire.get(..len).ok_or(ClassedError::Truncated)?;
    let (plaintext, _) = direction
        .open(&record[HEADER_LEN..], &[class.0])
        .map_err(ClassedError::from)?;
    let plaintext = Zeroizing::new(plaintext);
    let Some((occupancy_bytes, body)) = plaintext.split_first_chunk::<OCCUPANCY_LEN>() else {
        return Err(ClassedError::Refused);
    };
    let occupancy = u16::from_le_bytes(*occupancy_bytes);
    if occupancy == PROGRESS_OCCUPANCY {
        // One encoding: the smallest class, and nothing after the
        // occupancy. The value in a larger class is no record.
        if class != table.smallest() || body.iter().any(|&b| b != 0) {
            return Err(ClassedError::Refused);
        }
        return Ok(Record::Progress { consumed: len });
    }
    let (payload, pad) = body
        .split_at_checked(usize::from(occupancy))
        .ok_or(ClassedError::Refused)?;
    if pad.iter().any(|&b| b != 0) {
        return Err(ClassedError::Refused);
    }
    Ok(Record::Data(Opened {
        payload: payload.to_vec(),
        class,
        consumed: len,
    }))
}

/// Seal `plaintext`, a whole class's length, as one record of `class`.
fn seal_plaintext(
    direction: &mut SendDirection,
    header_key: &mut HeaderKey,
    class: ClassId,
    plaintext: &[u8],
) -> Result<Vec<u8>, ClassedError> {
    let header = class.0 ^ header_key.mask(direction);
    let (ciphertext, _) = direction
        .seal(plaintext, &[class.0])
        .map_err(ClassedError::from)?;
    let mut wire = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    wire.push(header);
    wire.extend_from_slice(&ciphertext);
    Ok(wire)
}

/// Seal `payload` as one record of `class` with `direction`.
fn seal_record(
    direction: &mut SendDirection,
    table: &ClassTable,
    header_key: &mut HeaderKey,
    class: ClassId,
    payload: &[u8],
) -> Result<Vec<u8>, ClassedError> {
    let length = table
        .plaintext_len(class)
        .ok_or(ClassedError::UnknownClass)?;
    let occupancy = u16::try_from(payload.len()).map_err(|_| ClassedError::PayloadTooLarge)?;
    if payload.len() > length - OCCUPANCY_LEN {
        return Err(ClassedError::PayloadTooLarge);
    }
    let mut plaintext = Zeroizing::new(vec![0u8; length]);
    plaintext[..OCCUPANCY_LEN].copy_from_slice(&occupancy.to_le_bytes());
    plaintext[OCCUPANCY_LEN..OCCUPANCY_LEN + payload.len()].copy_from_slice(payload);
    seal_plaintext(direction, header_key, class, &plaintext)
}

/// The record framer over a session's [`SendDirection`].
pub struct ClassedSealer {
    direction: SendDirection,
    table: ClassTable,
    header_key: HeaderKey,
}

impl ClassedSealer {
    /// The sealer for `direction`, padding to `table`.
    #[must_use]
    pub fn new(direction: SendDirection, table: ClassTable) -> Self {
        Self {
            direction,
            table,
            header_key: HeaderKey::new(),
        }
    }

    /// The table this half pads to.
    #[must_use]
    pub fn table(&self) -> &ClassTable {
        &self.table
    }

    /// Seal `payload` as one record of `class`.
    ///
    /// # Errors
    ///
    /// [`ClassedError::Poisoned`] when the direction is already dead, before
    /// the class or the length is considered; [`ClassedError::UnknownClass`]
    /// or [`ClassedError::PayloadTooLarge`] before anything is spent;
    /// [`ClassedError::State`] when the direction cannot advance, which
    /// kills it.
    pub fn seal(&mut self, class: ClassId, payload: &[u8]) -> Result<Vec<u8>, ClassedError> {
        refuse_if_dead(self.direction.is_dead())?;
        seal_record(
            &mut self.direction,
            &self.table,
            &mut self.header_key,
            class,
            payload,
        )
    }

    /// Seal one progress record: the smallest class, occupancy
    /// [`PROGRESS_OCCUPANCY`], and zeros. It carries nothing.
    ///
    /// # Errors
    ///
    /// [`ClassedError::Poisoned`] when the direction is already dead;
    /// [`ClassedError::State`] when it cannot advance, which kills it.
    pub fn seal_progress(&mut self) -> Result<Vec<u8>, ClassedError> {
        refuse_if_dead(self.direction.is_dead())?;
        let class = self.table.smallest();
        let length = self
            .table
            .plaintext_len(class)
            .ok_or(ClassedError::UnknownClass)?;
        let mut plaintext = vec![0u8; length];
        plaintext
            .first_chunk_mut::<OCCUPANCY_LEN>()
            .ok_or(ClassedError::UnknownClass)?
            .copy_from_slice(&PROGRESS_OCCUPANCY.to_le_bytes());
        seal_plaintext(&mut self.direction, &mut self.header_key, class, &plaintext)
    }
}

/// The record framer over a session's [`RecvDirection`].
pub struct ClassedOpener {
    direction: RecvDirection,
    table: ClassTable,
    header_key: HeaderKey,
}

impl ClassedOpener {
    /// The opener for `direction`, reading `table`.
    #[must_use]
    pub fn new(direction: RecvDirection, table: ClassTable) -> Self {
        Self {
            direction,
            table,
            header_key: HeaderKey::new(),
        }
    }

    /// The table this half reads.
    #[must_use]
    pub fn table(&self) -> &ClassTable {
        &self.table
    }

    /// How many wire bytes the record that starts with `header` takes.
    /// Spends nothing. A reader reads one byte, asks, then reads the rest.
    ///
    /// # Errors
    ///
    /// [`ClassedError::Refused`] for a class outside the table, which
    /// poisons the direction; [`ClassedError::Poisoned`] after any failure.
    pub fn record_len(&mut self, header: u8) -> Result<usize, ClassedError> {
        refuse_if_dead(self.direction.is_dead())?;
        let result = announced(&self.direction, &self.table, &mut self.header_key, header);
        self.poison_unless_truncated(result.map(|(_, len)| len))
    }

    /// Open the record at the front of `wire`, which must be a payload. A
    /// progress record here is out of place and is refused: this is the
    /// opener for a place where the sender owes data, the first record of a
    /// session among them.
    ///
    /// # Errors
    ///
    /// [`ClassedError::Truncated`] when `wire` holds less than the record,
    /// with nothing spent. Every other error poisons the direction:
    /// [`ClassedError::Refused`], [`ClassedError::State`], and
    /// [`ClassedError::Poisoned`] after any of them.
    pub fn open(&mut self, wire: &[u8]) -> Result<Opened, ClassedError> {
        refuse_if_dead(self.direction.is_dead())?;
        let result = open_next(&mut self.direction, &self.table, &mut self.header_key, wire)
            .and_then(|record| match record {
                Record::Data(opened) => Ok(opened),
                Record::Progress { .. } => Err(ClassedError::Refused),
            });
        self.poison_unless_truncated(result)
    }

    /// Open the record at the front of `wire`, where a progress record may
    /// come: a payload or [`Record::Progress`]. Whether one may come at
    /// this point of the exchange is the caller's rule, not this half's.
    ///
    /// # Errors
    ///
    /// As [`Self::open`], less its refusal of a progress record.
    pub fn open_record(&mut self, wire: &[u8]) -> Result<Record, ClassedError> {
        refuse_if_dead(self.direction.is_dead())?;
        let result = open_next(&mut self.direction, &self.table, &mut self.header_key, wire);
        self.poison_unless_truncated(result)
    }

    /// End this half and return the direction it framed.
    ///
    /// The header-key cache stays with the half. The next [`ClassedOpener`]
    /// around this direction derives the key again, once, for the epoch the
    /// direction is on. The poison does not stay behind: it is on the
    /// direction, so a direction taken after a refusal refuses in a new half
    /// too.
    #[must_use = "the direction is the session's receiving half"]
    pub fn into_direction(self) -> RecvDirection {
        self.direction
    }

    fn poison_unless_truncated<T>(
        &mut self,
        result: Result<T, ClassedError>,
    ) -> Result<T, ClassedError> {
        if matches!(&result, Err(error) if *error != ClassedError::Truncated) {
            self.direction.poison();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direction::REKEY_NONCES;

    fn keyed_send() -> SendDirection {
        SendDirection::new(
            Zeroizing::new([0x11; HASH_LEN]),
            Zeroizing::new([0x22; HASH_LEN]),
            [0x33; HASH_LEN],
        )
    }

    fn keyed_recv() -> RecvDirection {
        RecvDirection::new(
            Zeroizing::new([0x11; HASH_LEN]),
            Zeroizing::new([0x22; HASH_LEN]),
            [0x33; HASH_LEN],
        )
    }

    /// RPC_CHANNEL.md section 4.4's response classes.
    fn table() -> ClassTable {
        ClassTable::new(&[512, 16_384, 65_535]).unwrap()
    }

    fn sealer() -> ClassedSealer {
        ClassedSealer::new(keyed_send(), table())
    }

    fn opener(table: ClassTable) -> ClassedOpener {
        ClassedOpener::new(keyed_recv(), table)
    }

    fn pair() -> (ClassedSealer, ClassedOpener) {
        (sealer(), opener(table()))
    }

    /// Known answer, computed independently in Python (`hmac` over
    /// `hashlib.blake2s`, and a ChaCha20 block function checked against
    /// RFC 8439 section 2.3.2): the header key of the record key 0x22..22,
    /// and the mask at nonces 0, 7 and 999.
    #[test]
    fn known_answer_from_an_independent_implementation() {
        let direction = keyed_send();
        let key = direction.hkdf_from_record_key(RECORD_HEADER_DST);
        assert_eq!(
            hex(&key[..]),
            "0a5950b1e43f16769fa704b21ee5165652c90d1b417d7c18eb9ce3ccc7e93897"
        );
        assert_eq!(mask(&key, 0), 193);
        assert_eq!(mask(&key, 7), 213);
        assert_eq!(mask(&key, 999), 17);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Every class round-trips at no payload, some and the most, and the
    /// wire length is the class's.
    #[test]
    fn each_class_round_trips_at_its_length() {
        let (mut send, mut recv) = pair();
        let t = table();
        for index in 0..3u8 {
            let class = ClassId(index);
            let most = t.max_payload(class).unwrap();
            for len in [0, 1, most] {
                let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
                let wire = send.seal(class, &payload).unwrap();
                assert_eq!(wire.len(), t.wire_len(class).unwrap());
                let opened = recv.open(&wire).unwrap();
                assert_eq!(opened.payload, payload);
                assert_eq!(opened.class, class);
                assert_eq!(opened.consumed, wire.len());
            }
        }
    }

    #[test]
    fn the_smallest_fitting_class_is_chosen() {
        let t = table();
        assert_eq!(t.smallest_for(0), Some(ClassId(0)));
        assert_eq!(t.smallest_for(510), Some(ClassId(0)));
        assert_eq!(t.smallest_for(511), Some(ClassId(1)));
        assert_eq!(t.smallest_for(65_533), Some(ClassId(2)));
        assert_eq!(t.smallest_for(65_534), None);
        assert_eq!(t.largest(), ClassId(2));
    }

    /// A direction killed by a nonce that cannot advance answers nothing
    /// about the next record, not even that the class is unknown or that
    /// the payload does not fit.
    #[test]
    fn a_dead_sealer_refuses_before_it_looks_at_the_class() {
        let mut send = sealer();
        let fitting = send.table().smallest_for(1).expect("one byte fits a class");
        let unknown =
            ClassId(u8::try_from(send.table().len()).expect("a table's length fits a class byte"));
        // One byte past the class: a live sealer would say `PayloadTooLarge`.
        let past_the_class = vec![
            0u8;
            send.table()
                .max_payload(fitting)
                .expect("the fitting class is in the table")
                + 1
        ];
        send.direction.force_nonce(u64::MAX);
        assert_eq!(send.seal(fitting, b"a"), Err(ClassedError::State));
        assert_eq!(
            send.seal(unknown, b"a"),
            Err(ClassedError::Poisoned),
            "an unknown class on a dead direction"
        );
        assert_eq!(
            send.seal(fitting, &past_the_class),
            Err(ClassedError::Poisoned),
            "a payload past the class on a dead direction"
        );
    }

    #[test]
    fn a_payload_over_its_class_is_refused_before_anything_is_spent() {
        let (mut send, mut recv) = pair();
        assert_eq!(
            send.seal(ClassId(0), &[0u8; 511]),
            Err(ClassedError::PayloadTooLarge)
        );
        assert_eq!(send.seal(ClassId(3), b""), Err(ClassedError::UnknownClass));
        let wire = send.seal(ClassId(0), b"next").unwrap();
        assert_eq!(recv.open(&wire).unwrap().payload, b"next");
    }

    /// A short read spends nothing: the same record opens once whole.
    #[test]
    fn a_short_read_is_truncation_and_the_half_stays_usable() {
        let (mut send, mut recv) = pair();
        let wire = send.seal(ClassId(1), b"body").unwrap();
        assert_eq!(recv.open(&[]), Err(ClassedError::Truncated));
        assert_eq!(recv.open(&wire[..1]), Err(ClassedError::Truncated));
        assert_eq!(
            recv.open(&wire[..wire.len() - 1]),
            Err(ClassedError::Truncated)
        );
        assert_eq!(recv.record_len(wire[0]), Ok(wire.len()));
        assert_eq!(recv.open(&wire).unwrap().payload, b"body");
    }

    /// The class byte is bound: a byte that names another class in the
    /// table fails the tag, and the half opens nothing after.
    #[test]
    fn a_changed_class_byte_fails_and_poisons() {
        let (mut send, mut recv) = pair();
        let mut wire = send.seal(ClassId(0), b"body").unwrap();
        let good = send.seal(ClassId(0), b"after").unwrap();
        // Masked byte XOR 1 unmasks to class 1, which is in the table.
        wire[0] ^= 1;
        let len = table().wire_len(ClassId(1)).unwrap();
        wire.resize(len, 0);
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
        assert_eq!(recv.open(&good), Err(ClassedError::Poisoned));
    }

    #[test]
    fn a_class_outside_the_table_is_refused_and_poisons() {
        let mut send = sealer();
        let mut recv = opener(ClassTable::new(&[512]).unwrap());
        let wire = send.seal(ClassId(2), b"body").unwrap();
        assert_eq!(recv.record_len(wire[0]), Err(ClassedError::Refused));
        assert_eq!(recv.open(&wire), Err(ClassedError::Poisoned));
    }

    #[test]
    fn a_failed_tag_is_refused_and_poisons() {
        let (mut send, mut recv) = pair();
        let mut wire = send.seal(ClassId(0), b"body").unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 1;
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
        let wire = send.seal(ClassId(0), b"next").unwrap();
        assert_eq!(recv.open(&wire), Err(ClassedError::Poisoned));
    }

    /// Seal a raw plaintext as a record, past the framer's own encoding, so
    /// the receiver's checks on occupancy and pad can be reached.
    fn raw(direction: &mut SendDirection, class: ClassId, plaintext: &[u8]) -> Vec<u8> {
        let header = class.0 ^ HeaderKey::new().mask(direction);
        let (ct, _) = direction.seal(plaintext, &[class.0]).unwrap();
        let mut wire = vec![header];
        wire.extend_from_slice(&ct);
        wire
    }

    /// The unmasked class byte is the associated data, exactly: a record
    /// sealed by hand under class 0's byte opens, and one whose header names
    /// class 0 but whose ciphertext was sealed under class 1's byte does
    /// not, though its length is class 0's.
    #[test]
    fn the_class_byte_is_the_associated_data() {
        for (ad, opens) in [(0u8, true), (1u8, false)] {
            let mut send = keyed_send();
            let mut recv = opener(table());
            let header = HeaderKey::new().mask(&send);
            let (ct, _) = send.seal(&[0u8; 512], &[ad]).unwrap();
            let mut wire = vec![header];
            wire.extend_from_slice(&ct);
            assert_eq!(recv.open(&wire).is_ok(), opens, "sealed under {ad}");
        }
    }

    #[test]
    fn an_occupancy_past_the_class_is_refused() {
        let mut send = keyed_send();
        let mut recv = opener(table());
        let mut plaintext = vec![0u8; 512];
        plaintext[..2].copy_from_slice(&511u16.to_le_bytes());
        let wire = raw(&mut send, ClassId(0), &plaintext);
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
    }

    #[test]
    fn a_pad_that_is_not_zero_is_refused() {
        let mut send = keyed_send();
        let mut recv = opener(table());
        let mut plaintext = vec![0u8; 512];
        plaintext[..2].copy_from_slice(&4u16.to_le_bytes());
        plaintext[2..6].copy_from_slice(b"body");
        plaintext[511] = 1;
        let wire = raw(&mut send, ClassId(0), &plaintext);
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
    }

    /// Across the rekey boundary: the last record of an epoch is masked
    /// under the old header key and the first of the next under the new one,
    /// and both open.
    #[test]
    fn the_header_key_follows_the_rekey() {
        let (mut send, mut recv) = pair();
        send.direction.force_nonce(REKEY_NONCES - 1);
        recv.direction.force_nonce(REKEY_NONCES - 1);
        let old_key = send.direction.hkdf_from_record_key(RECORD_HEADER_DST);
        let last = send.seal(ClassId(0), b"last").unwrap();
        assert_eq!(last[0], mask(&old_key, REKEY_NONCES - 1));
        let new_key = send.direction.hkdf_from_record_key(RECORD_HEADER_DST);
        assert_ne!(*old_key, *new_key, "rekey moved the record key");
        let first = send.seal(ClassId(0), b"first").unwrap();
        assert_eq!(first[0], mask(&new_key, 0));
        assert_eq!(recv.open(&last).unwrap().payload, b"last");
        assert_eq!(recv.open(&first).unwrap().payload, b"first");
    }

    /// The same class does not show the same byte record after record.
    #[test]
    fn the_class_byte_is_not_sent_in_the_clear() {
        let (mut send, _) = pair();
        let bytes: std::collections::HashSet<u8> = (0..64)
            .map(|_| send.seal(ClassId(0), b"").unwrap()[0])
            .collect();
        assert!(bytes.len() > 16, "{} distinct header bytes", bytes.len());
    }

    /// The cause stays a [`ClassedError`] under the `io::Error` a caller
    /// builds, and its text is the variant's meaning rather than its name.
    #[test]
    fn an_error_carries_its_cause() {
        let error = ClassedError::Refused;
        let io_error = std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        let source = io_error
            .get_ref()
            .and_then(|source| source.downcast_ref::<ClassedError>());
        assert_eq!(source, Some(&ClassedError::Refused));
        assert_eq!(source.unwrap().to_string(), "the record was refused");
        assert_eq!(
            ClassedError::Truncated.to_string(),
            "the record is short of its length"
        );
    }

    /// Taking the direction out ends the half. The next half derives its
    /// header key again and opens the following record.
    #[test]
    fn a_direction_taken_out_opens_the_next_record_in_a_new_half() {
        let (mut send, mut recv) = pair();
        let wire = send.seal(ClassId(1), b"request").unwrap();
        assert_eq!(recv.open(&wire[..1]), Err(ClassedError::Truncated));
        assert_eq!(recv.open(&wire).unwrap().payload, b"request");
        let direction = recv.into_direction();
        assert_eq!(direction.opened(), 1);
        let mut recv = ClassedOpener::new(direction, table());
        let wire = send.seal(ClassId(0), b"second").unwrap();
        assert_eq!(recv.open(&wire).unwrap().payload, b"second");
    }

    /// Known answer for one whole record, computed independently in Python
    /// (shekyl-dev `scripts/rpc-channel/noise_vectors.py`, whose
    /// ChaCha20-Poly1305 reproduces RFC 8439 section 2.8.2 first): record
    /// key 0x22..22, nonce 0, class 0 of the channel's table, payload
    /// `shekyl`. It pins how a record is laid out: the masked class byte,
    /// the occupancy's byte order (little-endian), the pad and the
    /// associated data, all at once.
    #[test]
    fn one_record_matches_an_independent_implementation() {
        let mut send = sealer();
        let wire = send.seal(ClassId(0), b"shekyl").unwrap();
        assert_eq!(wire.len(), 1 + 512 + 16);
        assert_eq!(wire[0], 0xc1);
        assert_eq!(
            hex(&wire[wire.len() - 16..]),
            "4f75644ca70c8c4edd6e9fafb11fa94c"
        );
        let digest = <blake2::Blake2s256 as blake2::Digest>::digest(&wire);
        assert_eq!(
            hex(&digest),
            "c853046b4a0e203a91ccf1ac0be7d607ac98a80fa6fc8e8cb8c98e2c069fabf6"
        );
    }

    /// Known answer for the progress record, computed independently in
    /// Python (the same script): record key 0x22..22, nonce 0, class 0,
    /// occupancy 65,535 little-endian and 510 zeros. It opens as progress,
    /// and consumes its 529 bytes.
    #[test]
    fn the_progress_record_matches_an_independent_implementation() {
        let (mut send, mut recv) = pair();
        let wire = send.seal_progress().unwrap();
        assert_eq!(wire.len(), 529);
        assert_eq!(wire[0], 0xc1);
        assert_eq!(
            hex(&wire[wire.len() - 16..]),
            "b02f494d52c24e93f60b971a6e48a5e5"
        );
        let digest = <blake2::Blake2s256 as blake2::Digest>::digest(&wire);
        assert_eq!(
            hex(&digest),
            "a3fe7318f98e16efb5961c71e9846f06717ae8f29aa023cd7a61b6a9a329a84e"
        );
        assert_eq!(
            recv.open_record(&wire),
            Ok(Record::Progress { consumed: 529 })
        );
    }

    /// A plaintext of `class` with `occupancy` in front and `body` after
    /// it, sealed as it stands: what a sender that is not this crate could
    /// put on the wire.
    fn sealed_raw(send: &mut ClassedSealer, class: ClassId, occupancy: u16, tail: u8) -> Vec<u8> {
        let length = send.table.plaintext_len(class).unwrap();
        let mut plaintext = vec![0u8; length];
        plaintext[..OCCUPANCY_LEN].copy_from_slice(&occupancy.to_le_bytes());
        plaintext[length - 1] = tail;
        seal_plaintext(&mut send.direction, &mut send.header_key, class, &plaintext).unwrap()
    }

    /// Progress records and payloads interleave on one direction, each
    /// opened as what it is, and an empty payload is still a payload.
    #[test]
    fn a_progress_record_is_neither_a_payload_nor_an_empty_one() {
        let (mut send, mut recv) = pair();
        let wires = [
            send.seal_progress().unwrap(),
            send.seal(ClassId(0), b"").unwrap(),
            send.seal_progress().unwrap(),
            send.seal(ClassId(1), b"answer").unwrap(),
        ];
        assert!(matches!(
            recv.open_record(&wires[0]),
            Ok(Record::Progress { consumed: 529 })
        ));
        let Ok(Record::Data(empty)) = recv.open_record(&wires[1]) else {
            panic!("an empty payload is data");
        };
        assert!(empty.payload.is_empty());
        assert!(matches!(
            recv.open_record(&wires[2]),
            Ok(Record::Progress { .. })
        ));
        let Ok(Record::Data(answer)) = recv.open_record(&wires[3]) else {
            panic!("a payload is data");
        };
        assert_eq!(answer.payload, b"answer");
    }

    /// The value means progress in one encoding only. In either larger
    /// class it is refused; with a byte set after it, it is refused; and
    /// the value below it, which names no payload either, is refused in
    /// every class. Each refusal poisons. Red edit: accept the value in any
    /// class, or skip the check of what follows it.
    #[test]
    fn the_progress_value_is_refused_anywhere_but_its_one_encoding() {
        let below = PROGRESS_OCCUPANCY - 1;
        let cases = [
            (ClassId(1), PROGRESS_OCCUPANCY, 0),
            (ClassId(2), PROGRESS_OCCUPANCY, 0),
            (ClassId(0), PROGRESS_OCCUPANCY, 1),
            (ClassId(0), below, 0),
            (ClassId(1), below, 0),
            (ClassId(2), below, 0),
        ];
        for (class, occupancy, tail) in cases {
            let (mut send, mut recv) = pair();
            let wire = sealed_raw(&mut send, class, occupancy, tail);
            assert_eq!(
                recv.open_record(&wire),
                Err(ClassedError::Refused),
                "{class:?} {occupancy} {tail}"
            );
            assert!(recv.into_direction().is_dead());
        }
    }

    /// Where the sender owes data, a progress record is out of place:
    /// [`ClassedOpener::open`] refuses it and the direction is dead. Red
    /// edit: let `open` return an empty payload for one.
    #[test]
    fn a_progress_record_where_data_is_owed_is_refused() {
        let (mut send, mut recv) = pair();
        let wire = send.seal_progress().unwrap();
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
        assert!(recv.into_direction().is_dead());
    }

    /// Two records back to back in one buffer: each open consumes exactly
    /// its own record, and the next opens from where it stopped.
    #[test]
    fn records_back_to_back_open_one_at_a_time() {
        let (mut send, mut recv) = pair();
        let mut wire = send.seal(ClassId(0), b"first").unwrap();
        let first_len = wire.len();
        wire.extend(send.seal(ClassId(1), b"second").unwrap());
        let opened = recv.open(&wire).unwrap();
        assert_eq!(opened.payload, b"first");
        assert_eq!(opened.consumed, first_len);
        let opened = recv.open(&wire[first_len..]).unwrap();
        assert_eq!(opened.payload, b"second");
        assert_eq!(opened.consumed, wire.len() - first_len);
    }

    /// The poison is on the direction: one taken out of a refused opener
    /// and wrapped again refuses the next record, though that record is
    /// genuine.
    #[test]
    fn a_refused_direction_cannot_be_wrapped_into_a_working_half() {
        let (mut send, mut recv) = pair();
        let mut bad = send.seal(ClassId(0), b"body").unwrap();
        let good = send.seal(ClassId(0), b"after").unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(recv.open(&bad), Err(ClassedError::Refused));
        let mut again = ClassedOpener::new(recv.into_direction(), table());
        assert_eq!(again.open(&good), Err(ClassedError::Poisoned));
    }

    /// A refusal that is not the tag's (a class outside the table) poisons
    /// the direction too.
    #[test]
    fn every_refusal_but_truncation_poisons_the_direction() {
        let mut send = sealer();
        let mut recv = opener(ClassTable::new(&[512]).unwrap());
        let wire = send.seal(ClassId(2), b"body").unwrap();
        assert_eq!(recv.open(&wire), Err(ClassedError::Refused));
        let direction = recv.into_direction();
        let mut again = ClassedOpener::new(direction, table());
        assert_eq!(again.open(&wire), Err(ClassedError::Poisoned));
    }

    /// `Opened` prints the payload's length, not the payload.
    #[test]
    fn opened_does_not_print_its_payload() {
        let opened = Opened {
            payload: b"secret".to_vec(),
            class: ClassId(0),
            consumed: 529,
        };
        let printed = format!("{opened:?}");
        assert!(
            !printed.contains("secret") && !printed.contains("115"),
            "{printed}"
        );
        assert!(printed.contains("<6 bytes>"), "{printed}");
    }

    #[test]
    fn a_table_breaking_a_rule_is_refused() {
        assert_eq!(ClassTable::new(&[]), Err(ClassTableError::RowCount(0)));
        let rows: Vec<usize> = (2..259).collect();
        assert_eq!(ClassTable::new(&rows), Err(ClassTableError::RowCount(257)));
        assert!(ClassTable::new(&rows[..256]).is_ok());
        assert_eq!(ClassTable::new(&[1]), Err(ClassTableError::RowLength(1)));
        assert_eq!(
            ClassTable::new(&[512, 65_536]),
            Err(ClassTableError::RowLength(65_536))
        );
        assert_eq!(ClassTable::new(&[512, 512]), Err(ClassTableError::Order));
        assert_eq!(ClassTable::new(&[600, 512]), Err(ClassTableError::Order));
        assert!(ClassTable::new(&[2]).is_ok());
    }
}
