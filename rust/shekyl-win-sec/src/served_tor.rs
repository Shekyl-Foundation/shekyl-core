// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The one Tor a loopback listener serves (`SERVE_TARGET_SOCKET.md` §4.2,
//! `SH-14`).
//!
//! On Windows the serving host listens on a loopback port, which any local
//! process can reach. It serves a connection only when the connection's
//! other end belongs to the managed Tor it launched. [`ServedTor`] holds
//! that Tor: its process ID and a handle to its process, so the ID names
//! that process and no other while it is held (an ID is reused only once
//! every handle to its process is closed). The spawn holds the Tor it
//! launched ([`ServedTor::hold`]); the hold ends when that Tor ends, and a
//! respawned Tor is held anew.
//!
//! [`ServedTor::admits`] reads the system's table of TCP connections
//! (`GetExtendedTcpTable`, the connections class) for the row whose local
//! end is the accepted connection's peer and whose remote end is the
//! listener. The connection is served only when exactly one row matches,
//! that row's process is the held Tor, and the held Tor is still running.
//! No Tor held, no row, more than one, or any other process: not served.
//! Measured on Windows 11 and under `LocalService`, without elevation
//! (`docs/benchmarks/serve_target_windows_owner_20261224.md`): the lookup
//! named the other end's process 200 times in 200 and took 1 ms to 2 ms.
//!
//! The table is bytes this process did not produce, and is read as such
//! (rule 44): its size is capped before it sizes a buffer, the regrow is
//! bounded by count, and its entry count is checked against the bytes
//! before it sizes a loop.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};

use crate::process::{os_error, ProcessHandle};
use crate::sid::last_error;

/// The largest table read, in bytes: about 700,000 connections. A larger
/// size from the system is refused, and nothing is served while it holds.
const MAX_TABLE_BYTES: u32 = 16 * 1024 * 1024;

/// How many times the table is read when it grows between the call that
/// sizes the buffer and the call that fills it.
const TABLE_READS: usize = 4;

/// Words in one `MIB_TCPROW_OWNER_PID`: state, local address, local port,
/// remote address, remote port, owning process.
const ROW_WORDS: usize = 6;

/// The Tor a loopback listener serves, or none. Cloned, it is the same
/// record: the listener reads it and the spawn holds the Tor in it.
#[derive(Clone)]
pub struct ServedTor {
    held: Arc<Mutex<Held>>,
}

/// The record, under its lock.
struct Held {
    /// The Tor held now, if one is.
    tor: Option<HeldTor>,
    /// The next hold's number, so an ended hold clears only itself.
    next: u64,
}

/// A held Tor: its ID and a handle to its process.
struct HeldTor {
    pid: u32,
    process: ProcessHandle,
    hold: u64,
}

/// Whether a connection is the held Tor's, and when it is not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Exactly one row matches, and its process is the held Tor, running.
    Tor,
    /// No Tor is held: none was launched, or the one launched has ended.
    NoTorHeld,
    /// The held Tor's process has exited.
    TorEnded,
    /// No row matches: the other end is gone, or is not a TCP connection
    /// to this listener.
    NoRow,
    /// More than one row matches.
    ManyRows,
    /// The one row's process is not the held Tor.
    OtherProcess,
    /// An end is not an IPv4 address. The listener binds IPv4 loopback and
    /// no other, so its connections have none.
    NotIpv4,
}

/// Ends a hold when dropped: the record holds no Tor after it, unless a
/// later hold has replaced this one.
#[must_use = "the hold ends when this is dropped"]
pub struct TorHold {
    held: Arc<Mutex<Held>>,
    hold: u64,
}

impl ServedTor {
    /// A record holding no Tor. Every connection is refused until one is
    /// held.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            held: Arc::new(Mutex::new(Held { tor: None, next: 0 })),
        }
    }

    /// Hold the process `pid` as the Tor served, replacing any held before.
    ///
    /// `pid` must name the process meant while this runs: the caller holds
    /// the process's own handle (the spawn's child), so the ID cannot have
    /// been reused. The process is opened before the record changes. From
    /// there the record holds its own handle, so the ID stays the process's
    /// for as long as this hold is the one installed.
    ///
    /// # Errors
    ///
    /// The OS error when the process cannot be opened. The record is left
    /// as it was: a hold still alive keeps its process, and an empty
    /// record stays empty.
    #[allow(unsafe_code)]
    pub fn hold(&self, pid: u32) -> io::Result<TorHold> {
        // SAFETY: no pointer arguments; the handle is checked below.
        let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            return Err(os_error(last_error()));
        }
        let process = ProcessHandle(raw);
        let mut held = lock(&self.held);
        let hold = held.next;
        held.next = held.next.wrapping_add(1);
        // The previous handle drops here, once this one is in its place.
        held.tor = Some(HeldTor { pid, process, hold });
        Ok(TorHold {
            held: Arc::clone(&self.held),
            hold,
        })
    }

    /// Whether the connection from `peer` to `listener`, the accepted
    /// socket's peer and local addresses, is the held Tor's.
    ///
    /// The record stays locked through the read, so a hold that ends meanwhile
    /// waits for it, and the handle that keeps the ID the Tor's is open
    /// throughout. It blocks for the table's read, 1 ms to 2 ms measured.
    ///
    /// # Errors
    ///
    /// The OS error when the held Tor or the table cannot be read, or a
    /// table larger than this reads. The connection is not served.
    pub fn admits(&self, peer: SocketAddr, listener: SocketAddr) -> io::Result<Admission> {
        let (SocketAddr::V4(peer), SocketAddr::V4(listener)) = (peer, listener) else {
            return Ok(Admission::NotIpv4);
        };
        let held = lock(&self.held);
        let Some(tor) = &held.tor else {
            return Ok(Admission::NoTorHeld);
        };
        if tor.process.wait(Duration::ZERO)? {
            return Ok(Admission::TorEnded);
        }
        let table = connections()?;
        Ok(match owners(&table, peer, listener)?.as_slice() {
            [] => Admission::NoRow,
            [pid] if *pid == tor.pid => Admission::Tor,
            [_] => Admission::OtherProcess,
            _ => Admission::ManyRows,
        })
    }
}

impl std::fmt::Debug for ServedTor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The ID is not said: it is the record's to compare, not to show.
        f.debug_struct("ServedTor")
            .field("holds", &lock(&self.held).tor.is_some())
            .finish()
    }
}

/// The same record, not an equal one.
impl PartialEq for ServedTor {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.held, &other.held)
    }
}

impl Eq for ServedTor {}

impl Drop for TorHold {
    fn drop(&mut self) {
        let mut held = lock(&self.held);
        if held.tor.as_ref().is_some_and(|tor| tor.hold == self.hold) {
            held.tor = None;
        }
    }
}

/// The record's lock, poisoning tolerated: every critical section leaves
/// it whole (one assignment, or reads).
fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The system's IPv4 TCP connections, as `GetExtendedTcpTable` fills them
/// with their owning processes, in `u32` words so every row is aligned.
#[allow(unsafe_code)]
fn connections() -> io::Result<Vec<u32>> {
    let mut words: Vec<u32> = Vec::new();
    for _ in 0..TABLE_READS {
        let capacity = words.len().checked_mul(4).ok_or_else(too_large)?;
        let mut size = u32::try_from(capacity).map_err(|_| too_large())?;
        let buffer = if words.is_empty() {
            std::ptr::null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        // SAFETY: `buffer` is null with `size` 0, or `size` bytes the call
        // may write; `size` is a local.
        let code = unsafe {
            GetExtendedTcpTable(
                buffer,
                &raw mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        match code {
            NO_ERROR => return Ok(words),
            ERROR_INSUFFICIENT_BUFFER => {
                if size > MAX_TABLE_BYTES {
                    return Err(too_large());
                }
                let needed = usize::try_from(size.div_ceil(4)).map_err(|_| too_large())?;
                words = vec![0; needed];
            }
            code => return Err(os_error(code)),
        }
    }
    Err(io::Error::other(
        "the TCP table kept growing between its reads",
    ))
}

/// The owning process of every row whose local end is `peer` and whose
/// remote end is `listener`.
///
/// # Errors
///
/// A table whose entry count needs more words than it holds.
fn owners(table: &[u32], peer: SocketAddrV4, listener: SocketAddrV4) -> io::Result<Vec<u32>> {
    // An empty buffer is a table the system filled with nothing.
    let Some((&count, rows)) = table.split_first() else {
        return Ok(Vec::new());
    };
    let count = usize::try_from(count).map_err(|_| malformed())?;
    if count > rows.len() / ROW_WORDS {
        return Err(malformed());
    }
    Ok(rows
        .chunks_exact(ROW_WORDS)
        .take(count)
        .filter_map(|row| match *row {
            [_state, local, local_port, remote, remote_port, pid]
                if end(local, local_port) == peer && end(remote, remote_port) == listener =>
            {
                Some(pid)
            }
            _ => None,
        })
        .collect())
}

/// An end as the table gives it: the address in network order, and the
/// port in network order in the word's first two bytes.
fn end(address: u32, port: u32) -> SocketAddrV4 {
    let [high, low, _, _] = port.to_ne_bytes();
    SocketAddrV4::new(
        Ipv4Addr::from(address.to_ne_bytes()),
        u16::from_be_bytes([high, low]),
    )
}

fn too_large() -> io::Error {
    io::Error::other("the TCP table is larger than the lookup reads")
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the TCP table's entry count is beyond its rows",
    )
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::{end, owners, Admission, ServedTor, ROW_WORDS};

    fn word(addr: SocketAddrV4) -> (u32, u32) {
        let [high, low] = addr.port().to_be_bytes();
        (
            u32::from_ne_bytes(addr.ip().octets()),
            u32::from_ne_bytes([high, low, 0, 0]),
        )
    }

    fn row(state: u32, local: SocketAddrV4, remote: SocketAddrV4, pid: u32) -> [u32; ROW_WORDS] {
        let (la, lp) = word(local);
        let (ra, rp) = word(remote);
        [state, la, lp, ra, rp, pid]
    }

    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_001);
    const LISTENER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_000);

    #[test]
    fn an_end_reads_back_as_written() {
        let (address, port) = word(PEER);
        assert_eq!(end(address, port), PEER);
    }

    /// Only the row from the peer to the listener is the connection's: the
    /// listener's own row for it runs the other way.
    #[test]
    fn the_peers_row_is_the_one_that_counts() {
        let mut table = vec![3];
        table.extend(row(5, PEER, LISTENER, 77));
        table.extend(row(5, LISTENER, PEER, 11));
        table.extend(row(
            5,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_002),
            LISTENER,
            88,
        ));
        assert_eq!(owners(&table, PEER, LISTENER).expect("read"), vec![77]);
    }

    /// Rule 44: a count beyond the rows the buffer holds is refused, never
    /// read past.
    #[test]
    fn a_count_beyond_the_rows_is_refused() {
        let mut table = vec![2];
        table.extend(row(5, PEER, LISTENER, 77));
        assert!(owners(&table, PEER, LISTENER).is_err());
    }

    /// Rows past the count are not the table's.
    #[test]
    fn rows_past_the_count_are_not_read() {
        let mut table = vec![0];
        table.extend(row(5, PEER, LISTENER, 77));
        assert_eq!(
            owners(&table, PEER, LISTENER).expect("read"),
            Vec::<u32>::new()
        );
    }

    #[test]
    fn an_empty_buffer_is_no_rows() {
        assert_eq!(
            owners(&[], PEER, LISTENER).expect("read"),
            Vec::<u32>::new()
        );
    }

    /// One connection to a loopback listener, from this process: its peer
    /// and the listener's address, with both ends held open.
    fn connection() -> (
        std::net::TcpListener,
        std::net::TcpStream,
        std::net::TcpStream,
        std::net::SocketAddr,
        std::net::SocketAddr,
    ) {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let at = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(at).expect("connect");
        let (accepted, peer) = listener.accept().expect("accept");
        (listener, client, accepted, peer, at)
    }

    /// A process other than this one, alive until killed.
    fn other_process() -> std::process::Child {
        std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn a process")
    }

    /// This process holding itself as the Tor is served: the lookup finds
    /// the connection's own row. Red edit: match the row the other way
    /// round (local = listener), and this reads `NoRow`.
    #[test]
    fn the_held_process_is_served() {
        let (_listener, _client, _accepted, peer, at) = connection();
        let served = ServedTor::empty();
        let _hold = served.hold(std::process::id()).expect("hold");
        assert_eq!(served.admits(peer, at).expect("lookup"), Admission::Tor);
    }

    #[test]
    fn nothing_held_serves_nobody() {
        let (_listener, _client, _accepted, peer, at) = connection();
        let served = ServedTor::empty();
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::NoTorHeld
        );
    }

    /// A hold ends with its guard, and a later hold outlives an earlier
    /// guard: a respawn's hold is not cleared by its predecessor's end.
    #[test]
    fn a_hold_ends_with_its_guard_and_not_with_an_earlier_one() {
        let (_listener, _client, _accepted, peer, at) = connection();
        let served = ServedTor::empty();
        let first = served.hold(std::process::id()).expect("hold");
        let second = served.hold(std::process::id()).expect("hold again");
        drop(first);
        assert_eq!(served.admits(peer, at).expect("lookup"), Admission::Tor);
        drop(second);
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::NoTorHeld
        );
    }

    /// A connection from a process that is not the held Tor is refused,
    /// and once the held Tor has exited every connection is.
    #[test]
    fn another_process_and_an_ended_tor_are_refused() {
        let (_listener, _client, _accepted, peer, at) = connection();
        let mut tor = other_process();
        let served = ServedTor::empty();
        let _hold = served.hold(tor.id()).expect("hold");
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::OtherProcess
        );
        tor.kill().expect("kill");
        tor.wait().expect("reap");
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::TorEnded
        );
    }

    /// Process id 0 is the idle process, which `OpenProcess` refuses. That
    /// refusal is not a hold: an empty record stays empty, and a hold
    /// already in place keeps its process. Red edit: clear the record
    /// before `OpenProcess` returns, and the second lookup reads `NoTorHeld`.
    #[test]
    fn a_failed_open_leaves_the_record_as_it_was() {
        let (_listener, _client, _accepted, peer, at) = connection();
        let served = ServedTor::empty();
        assert!(served.hold(0).is_err(), "the idle process cannot be opened");
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::NoTorHeld
        );
        let hold = served.hold(std::process::id()).expect("hold");
        assert!(served.hold(0).is_err(), "the idle process cannot be opened");
        assert_eq!(served.admits(peer, at).expect("lookup"), Admission::Tor);
        drop(hold);
        assert_eq!(
            served.admits(peer, at).expect("lookup"),
            Admission::NoTorHeld
        );
    }
}
