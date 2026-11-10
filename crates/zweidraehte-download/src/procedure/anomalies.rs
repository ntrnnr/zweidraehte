//! Connection bracketing normalization.
//!
//! Procedures are assembled from mask templates and product fragments, which
//! leaves redundant or missing `Connect`/`Disconnect` controls at the seams.
//! One pass with a logical "connected" flag repairs them:
//!
//! - an adjacent `Disconnect`, `Connect` pair is removed;
//! - a `Connect` while connected, or a `Disconnect` while disconnected, is
//!   removed;
//! - a `Connect` is inserted before an active control while disconnected;
//! - of two consecutive `Restart`s the first is removed;
//! - a `Disconnect` is appended if the pass ends connected.
//!
//! `Restart` does not clear the flag. After a removal the pass steps back one
//! position and re-examines that control for the double-restart rule, which
//! is why removing the very first control is not representable.

use super::{Control, Procedure, ProcedureError};
use zweidraehte_ets_files::schema::{LdCtrlConnect, LdCtrlDisconnect, LoadControl};

impl Procedure {
    /// Normalize connection bracketing.
    pub fn correct_anomalies(&mut self) -> Result<(), ProcedureError> {
        let controls = &mut self.controls;
        let mut connected = false;

        // Signed, because a removal steps back before the loop's increment.
        let mut index: isize = 0;

        while (index as usize) < controls.len() {
            let i = index as usize;

            if controls[i].is_disconnect() && i + 1 < controls.len() && controls[i + 1].is_connect() {
                controls.drain(i..i + 2);
                index -= 1;
            } else if controls[i].is_connect() {
                if connected {
                    controls.remove(i);
                    index -= 1;
                } else {
                    connected = true;
                }
            } else if controls[i].is_disconnect() {
                if connected {
                    connected = false;
                } else {
                    controls.remove(i);
                    index -= 1;
                }
            } else if !connected && controls[i].is_active() {
                controls.insert(i, connect());
                connected = true;
            }

            // The double-restart rule looks at the control now at `index`,
            // which after a removal is the previous one.
            let Ok(current) = usize::try_from(index) else {
                return Err(ProcedureError::LeadingDisconnect);
            };

            if current < controls.len()
                && controls[current].is_restart()
                && current + 1 < controls.len()
                && controls[current + 1].is_restart()
            {
                controls.remove(current);
                index -= 1;
            }

            index += 1;
        }

        if connected {
            controls.push(disconnect());
        }

        Ok(())
    }
}

fn connect() -> Control {
    Control::record(LoadControl::LdCtrlConnect(LdCtrlConnect::default())).expect("a plain connect is a valid control")
}

fn disconnect() -> Control {
    Control::record(LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()))
        .expect("a plain disconnect is a valid control")
}
