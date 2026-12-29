//! A copy of what goes over a connection.

use super::{BusMedium, KnxConnector};
use crate::bus::BusResult as Result;

/// Which way a message went that a tap was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
    /// To the interface, which has accepted it.
    Sent,
    /// From the interface.
    Received,
}

/// Is given each cEMI message of a connection, and the medium of its bus if
/// the interface says so.
pub(crate) type Tap = Box<dyn Fn(Direction, &[u8], Option<BusMedium>) + Send>;

/// A connector that hands `tap` a copy of everything.
///
/// An interface shows other clients only what is for them, or for a group
/// (03/06/03, table 13). So a second connection cannot show what this one says
/// to a device.
pub(crate) struct Tapped<C> {
    pub connector: C,
    pub medium: Option<BusMedium>,
    pub tap: Tap,
}

impl<C: KnxConnector> KnxConnector for Tapped<C> {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        self.connector.send_cemi(cemi).await?;
        (self.tap)(Direction::Sent, cemi, self.medium);

        Ok(())
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        // Nothing is awaited after the message is there, so this can be
        // cancelled as the connector itself can.
        let cemi = self.connector.recv_cemi().await?;
        (self.tap)(Direction::Received, &cemi, self.medium);

        Ok(cemi)
    }

    async fn close(&mut self) -> Result<()> {
        self.connector.close().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::BusError;

    /// Confirms what it is sent, and is lost after that.
    struct Echo(Vec<Vec<u8>>);

    impl KnxConnector for Echo {
        async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
            if cemi.is_empty() {
                return Err(BusError::Timeout);
            }
            self.0.push([&[0x2E], &cemi[1..]].concat());

            Ok(())
        }

        async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
            self.0.pop().ok_or(BusError::Disconnected)
        }

        async fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_tap_has_what_was_sent_and_received() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = heard.clone();
        let tap = move |direction, cemi: &[u8], medium| {
            log.lock().expect("nobody panicked").push((direction, cemi.to_vec(), medium));
        };
        let medium = Some(BusMedium::Tp1);
        let mut connector = Tapped { connector: Echo(Vec::new()), medium, tap: Box::new(tap) };

        connector.send_cemi(&[0x11, 0x00]).await.expect("it is accepted");
        assert_eq!(connector.recv_cemi().await.expect("it is confirmed"), [0x2E, 0x00]);
        // Neither of these is a message.
        connector.send_cemi(&[]).await.expect_err("it is refused");
        connector.recv_cemi().await.expect_err("the connection is lost");

        let expected = [(Direction::Sent, vec![0x11, 0x00], medium), (Direction::Received, vec![0x2E, 0x00], medium)];
        assert_eq!(*heard.lock().expect("nobody panicked"), expected);
    }
}
