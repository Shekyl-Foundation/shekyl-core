// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Binding the endpoint in a test, and connecting to it as its Tor does.
//!
//! Tests bind the way production does (`SERVE_TARGET_SOCKET.md` §4.3): on a
//! Unix system each test makes its own owner-only directory with the account
//! crate's fixture and binds there, so two tests that serve the same fixture
//! persona never meet at one name. Nothing is read from the environment.
//!
//! On Windows the endpoint serves only the Tor its target holds (`SH-14`).
//! A test dials the endpoint from its own process, as the Tor would, so a
//! [`TestEndpoint`] holds this process as that Tor for as long as it lives.
//! Nothing is switched off: the check runs on every connection, and a
//! connection from any other process is closed unread.
//! Compiled for this crate's tests and, under `test-support`, for other
//! crates' tests.

use std::io;
use std::ops::Deref;
use std::sync::Arc;

use crate::countersign::PassSigner;
use crate::probe::Probes;
use crate::provider::ShardProvider;
use crate::{BindRefused, PServeEndpoint, ServePlace, ServeTarget};

/// One connection to a bound endpoint: the Unix socket on Unix systems,
/// loopback TCP on Windows.
#[cfg(unix)]
pub type TestStream = tokio::net::UnixStream;
/// One connection to a bound endpoint: the Unix socket on Unix systems,
/// loopback TCP on Windows.
#[cfg(windows)]
pub type TestStream = tokio::net::TcpStream;

/// Where a test binds, and the directory that place lives in, removed when
/// this is dropped.
pub struct TestPlace {
    place: ServePlace,
    #[cfg(unix)]
    _dir: shekyl_os_account::test_fixture::FixtureDir,
}

impl TestPlace {
    /// A new place: on a Unix system a fresh owner-only directory and a
    /// fixed name in it, on Windows an ephemeral loopback port.
    ///
    /// # Panics
    /// The fixture directory could not be made, or failed the assertion.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(unix)]
        {
            let dir = shekyl_os_account::test_fixture::tempdir().expect("a fixture directory");
            let asserted = crate::ServeSocketDir::assert(dir.path())
                .expect("the fixture directory is this account's alone");
            let name = crate::ServeSocketName::derive(
                &shekyl_network::Network::Regtest.name_id(),
                &[0x7a; 32],
            );
            Self {
                place: ServePlace::socket(asserted, name),
                _dir: dir,
            }
        }
        #[cfg(windows)]
        {
            Self {
                place: ServePlace::loopback(),
            }
        }
    }

    /// The place to bind at.
    #[must_use]
    pub fn place(&self) -> &ServePlace {
        &self.place
    }
}

impl Default for TestPlace {
    fn default() -> Self {
        Self::new()
    }
}

/// A bound endpoint and the place it is bound in. The endpoint is dropped
/// first, so its socket goes before its directory. On Windows it holds
/// this process as the Tor the endpoint serves.
pub struct TestEndpoint {
    endpoint: PServeEndpoint,
    _place: TestPlace,
    #[cfg(windows)]
    _tor: shekyl_win_sec::TorHold,
}

impl TestEndpoint {
    /// `endpoint`, bound at `place`, serving this process.
    ///
    /// # Panics
    /// On Windows, this process could not be held as the Tor served.
    fn serving_this_process(endpoint: PServeEndpoint, place: TestPlace) -> Self {
        #[cfg(windows)]
        let tor = hold_this_process(endpoint.target());
        Self {
            endpoint,
            _place: place,
            #[cfg(windows)]
            _tor: tor,
        }
    }
}

/// Hold this process as the Tor `target` serves (`SH-14`): a test dials
/// the endpoint from its own process, as the host's Tor does.
///
/// # Panics
/// This process could not be opened.
#[cfg(windows)]
pub fn hold_this_process(target: &ServeTarget) -> shekyl_win_sec::TorHold {
    target
        .served_tor()
        .hold(std::process::id())
        .expect("this process held as the Tor served")
}

impl Deref for TestEndpoint {
    type Target = PServeEndpoint;

    fn deref(&self) -> &PServeEndpoint {
        &self.endpoint
    }
}

/// [`PServeEndpoint::bind`] at a fresh [`TestPlace`].
///
/// # Panics
/// The bind was refused.
pub async fn bind(provider: Arc<dyn ShardProvider>, signer: Arc<dyn PassSigner>) -> TestEndpoint {
    try_bind(provider, signer).await.expect("bind")
}

/// [`PServeEndpoint::bind`] at a fresh [`TestPlace`], for a harness that
/// reports a refused bind as its own error.
///
/// # Errors
/// The bind's refusal.
///
/// # Panics
/// The fixture directory could not be made ([`TestPlace::new`]).
pub async fn try_bind(
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
) -> Result<TestEndpoint, BindRefused> {
    let place = TestPlace::new();
    let endpoint = PServeEndpoint::bind(place.place(), provider, signer).await?;
    Ok(TestEndpoint::serving_this_process(endpoint, place))
}

/// [`PServeEndpoint::bind_with_probes`] at a fresh [`TestPlace`].
///
/// # Panics
/// The bind was refused.
pub async fn bind_with_probes(
    provider: Arc<dyn ShardProvider>,
    signer: Arc<dyn PassSigner>,
    probes: Probes,
) -> TestEndpoint {
    let place = TestPlace::new();
    let endpoint = PServeEndpoint::bind_with_probes(place.place(), provider, signer, probes)
        .await
        .expect("bind");
    TestEndpoint::serving_this_process(endpoint, place)
}

/// Connect to `target` as the host's Tor does.
///
/// # Errors
/// The connect's.
pub async fn connect(target: &ServeTarget) -> io::Result<TestStream> {
    #[cfg(unix)]
    {
        tokio::net::UnixStream::connect(target.path()).await
    }
    #[cfg(windows)]
    {
        tokio::net::TcpStream::connect(target.addr()).await
    }
}
