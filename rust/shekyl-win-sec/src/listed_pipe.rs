// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A service's pipe for the accounts its operator lists (`RPC_CHANNEL.md`
//! §8, `INPUT_GRAMMAR.md` IG-Q125): the tunnel's consumers open it, and
//! Windows refuses every other account at the open.
//!
//! [`crate::pipe::OwnerOnlyPipeListener`] keeps an instance waiting beside
//! each one it hands out. This listener makes its waiting instance only when
//! [`ListedPipeListener::accept`] is called, so a server that takes a place
//! first has no instance out while every place is held, and a client beyond
//! them waits in `WaitNamedPipe` with nothing held for it. The name must
//! then be held by something else between two instances: the listener keeps
//! one instance of its own, disconnected, which no client can reach. While
//! it lives the name is this process's, and it lives as long as the
//! listener.

use std::io;

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::ERROR_NO_DATA;

use crate::pipe::{create_instance, PipeBindError};
use crate::sddl::OwnerOnlyDescriptor;
use crate::sid::{current_user_sid, SidString};

/// The server side of one pipe name, open to the accounts listed.
pub struct ListedPipeListener {
    name: String,
    descriptor: OwnerOnlyDescriptor,
    /// The instance a client may open now. It stays here while it waits, so
    /// an [`Self::accept`] that is dropped loses no client that had opened
    /// it.
    waiting: Option<NamedPipeServer>,
    /// The name's holder: the first instance, disconnected at once and never
    /// listened on again.
    _holder: NamedPipeServer,
}

const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<ListedPipeListener>();
};

impl ListedPipeListener {
    /// Take `name` for this process, refusing one already held, and open it
    /// to `clients` alone. No client is served until [`Self::accept`].
    ///
    /// Must be called inside a tokio runtime with I/O enabled.
    ///
    /// # Errors
    ///
    /// The account could not be read, the descriptor not built, or the name
    /// is held by another process.
    pub fn bind(name: String, clients: &[SidString]) -> Result<Self, PipeBindError> {
        let owner = current_user_sid()?;
        let descriptor = OwnerOnlyDescriptor::listed_pipe(&owner, clients)?;
        let holder = create_instance(&name, &descriptor, true).map_err(PipeBindError::Create)?;
        holder.disconnect().map_err(PipeBindError::Create)?;
        Ok(Self {
            name,
            descriptor,
            waiting: None,
            _holder: holder,
        })
    }

    /// The name this listener holds.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Wait for a client, and hand out its instance. The instance is made
    /// here, so nothing can be opened while nobody is accepting.
    ///
    /// Cancel-safe: dropping the wait keeps the instance, and a client that
    /// had opened it is the next call's.
    ///
    /// # Errors
    ///
    /// An instance could not be made, or its wait failed. The name is still
    /// this listener's, and the next call makes a new instance.
    pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        loop {
            let instance = match &self.waiting {
                Some(instance) => instance,
                None => {
                    let made = create_instance(&self.name, &self.descriptor, false)?;
                    self.waiting.insert(made)
                }
            };
            let connected = instance.connect().await;
            let instance = self.waiting.take();
            match (connected, instance) {
                (Ok(()), Some(instance)) => return Ok(instance),
                // The client opened the instance and left before this wait
                // saw it. That is one client's end, not the listener's.
                (Err(error), _) if is_no_data(&error) => {}
                (Err(error), _) => return Err(error),
                (Ok(()), None) => unreachable!("the instance was there across the wait"),
            }
        }
    }
}

fn is_no_data(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        == Some(ERROR_NO_DATA)
}
