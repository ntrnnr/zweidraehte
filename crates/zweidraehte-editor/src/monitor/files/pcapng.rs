//! A recording for network analysers.
//!
//! There is no link type for cEMI. The one for the contents of a protocol
//! (`LINKTYPE_WIRESHARK_UPPER_PDU`) names the dissector to use instead, which
//! exists under the name `cemi`.
//!
//! Every interface of the recording is one in the file, and our own operations
//! are another. What happened to a connection has no block of its own, so the
//! next frame has it as a comment.

use std::time::SystemTime;

use zweidraehte_client::CaptureMode;

use crate::monitor::recording::{Entry, Event, Recording, Source};

const SECTION_HEADER: u32 = 0x0A0D_0D0A;
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;

const LINKTYPE_WIRESHARK_UPPER_PDU: u16 = 252;
/// The tag with the name of the dissector.
const DISSECTOR_NAME: u16 = 12;

/// Options that any block, or the block in the name, can have.
const COMMENT: u16 = 1;
const SECTION_APPLICATION: u16 = 4;
const INTERFACE_NAME: u16 = 2;
const INTERFACE_TIME_RESOLUTION: u16 = 9;
const PACKET_DROP_COUNT: u16 = 4;

pub(super) fn write(recording: &Recording) -> Vec<u8> {
    let mut file = Vec::new();

    let mut header = Vec::new();
    header.extend(0x1A2B_3C4D_u32.to_le_bytes());
    header.extend(1_u16.to_le_bytes());
    header.extend(0_u16.to_le_bytes());
    // The length of the section is not given.
    header.extend((-1_i64).to_le_bytes());
    options(&mut header, &[(SECTION_APPLICATION, b"zweidraehte")]);
    block(&mut file, SECTION_HEADER, &header);

    let mut interfaces: Vec<String> = Vec::new();
    // A block of an interface has to be before the first frame from it.
    let mut interface = |file: &mut Vec<u8>, name: &str| -> u32 {
        let index = interfaces.iter().position(|known| known == name).unwrap_or_else(|| {
            interfaces.push(name.to_owned());

            let mut description = Vec::new();
            description.extend(LINKTYPE_WIRESHARK_UPPER_PDU.to_le_bytes());
            description.extend(0_u16.to_le_bytes());
            // Frames have no limit to their length.
            description.extend(0_u32.to_le_bytes());
            options(&mut description, &[(INTERFACE_NAME, name.as_bytes()), (INTERFACE_TIME_RESOLUTION, &[9])]);
            block(file, INTERFACE_DESCRIPTION, &description);

            interfaces.len() - 1
        });

        index as u32
    };

    let mut current = "KNX".to_owned();
    let mut comments: Vec<String> = Vec::new();
    let mut lost = 0_u64;
    for Entry { time, event } in recording {
        match event {
            Event::Connected(source) => current = name_of(source),
            Event::Disconnected(error) => comments.push(format!("Connection lost before this frame: {error}")),
            Event::FramesLost(Some(count)) => lost += u64::from(*count),
            Event::FramesLost(None) => comments.push("Frames were lost before this one".to_owned()),
            Event::Frame(frame) => {
                let id = interface(&mut file, if frame.is_own { "own operations" } else { &current });

                let mut contents = Vec::new();
                for (tag, value) in [(DISSECTOR_NAME, &b"cemi"[..]), (0, &[])] {
                    contents.extend(tag.to_be_bytes());
                    contents.extend((value.len() as u16).to_be_bytes());
                    contents.extend(value);
                }
                contents.extend(&frame.octets);

                // Before 1970 there was nothing to record.
                let time = time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
                let length = contents.len() as u32;
                let mut packet = Vec::new();
                for field in [id, (time >> 32) as u32, time as u32, length, length] {
                    packet.extend(field.to_le_bytes());
                }
                packet.extend(contents);
                pad(&mut packet);

                let count = lost.to_le_bytes();
                let mut described: Vec<_> = comments.iter().map(|comment| (COMMENT, comment.as_bytes())).collect();
                if lost > 0 {
                    described.push((PACKET_DROP_COUNT, &count));
                }
                options(&mut packet, &described);
                block(&mut file, ENHANCED_PACKET, &packet);

                comments.clear();
                lost = 0;
            }
        }
    }

    file
}

fn name_of(source: &Source) -> String {
    match source.mode {
        CaptureMode::Telegrams => source.interface.clone(),
        CaptureMode::BusMonitor => format!("{} (bus monitor)", source.interface),
    }
}

fn block(file: &mut Vec<u8>, kind: u32, body: &[u8]) {
    // The length is there twice, so that a reader can go backwards.
    let length = (body.len() as u32 + 12).to_le_bytes();
    file.extend(kind.to_le_bytes());
    file.extend(length);
    file.extend(body);
    file.extend(length);
}

/// Add `options` to a block whose length is a multiple of four.
fn options(body: &mut Vec<u8>, options: &[(u16, &[u8])]) {
    for (code, value) in options {
        let value = &value[..value.len().min(usize::from(u16::MAX))];
        body.extend(code.to_le_bytes());
        body.extend((value.len() as u16).to_le_bytes());
        body.extend(value);
        pad(body);
    }

    // The end of the options, also where there are none.
    body.extend([0; 4]);
}

fn pad(body: &mut Vec<u8>) {
    body.resize(body.len().next_multiple_of(4), 0);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use zweidraehte_client::BusError;

    use super::*;
    use crate::monitor::recording::Frame;

    fn number(octets: &[u8]) -> u32 {
        u32::from_le_bytes(octets.try_into().expect("they are four"))
    }

    /// The blocks of `file`, with their kind.
    fn blocks(mut file: &[u8]) -> Vec<(u32, &[u8])> {
        let mut blocks = Vec::new();
        while !file.is_empty() {
            let length = number(&file[4..8]) as usize;
            assert_eq!(length % 4, 0);
            assert_eq!(number(&file[length - 4..length]) as usize, length);
            blocks.push((number(&file[..4]), &file[8..length - 4]));
            file = &file[length..];
        }

        blocks
    }

    #[test]
    fn frames_have_their_interface_and_what_happened_before() {
        let octets = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
        let mut recording = Recording::new(10);
        for event in [
            Event::Connected(Source::new("Line", CaptureMode::Telegrams)),
            Event::Frame(Frame::new(octets, None)),
            Event::Frame(Frame::own(octets, None)),
            Event::FramesLost(Some(3)),
            Event::Disconnected(Arc::new(BusError::Disconnected)),
            Event::Frame(Frame::new(octets, None)),
        ] {
            recording.push(Entry { time: SystemTime::UNIX_EPOCH + Duration::new(5, 7), event });
        }

        let file = write(&recording);
        let blocks = blocks(&file);
        let kinds: Vec<_> = blocks.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [
            SECTION_HEADER,
            INTERFACE_DESCRIPTION,
            ENHANCED_PACKET,
            INTERFACE_DESCRIPTION,
            ENHANCED_PACKET,
            ENHANCED_PACKET
        ]);

        let packets: Vec<_> =
            blocks.iter().filter(|(kind, _)| *kind == ENHANCED_PACKET).map(|(_, body)| body).collect();
        assert_eq!(packets.iter().map(|body| number(&body[..4])).collect::<Vec<_>>(), [0, 1, 0]);
        assert_eq!((u64::from(number(&packets[0][4..8])) << 32) | u64::from(number(&packets[0][8..12])), 5_000_000_007);
        let has = |body: &[u8], text: &[u8]| body.windows(text.len()).any(|window| window == text);
        assert!(packets.iter().all(|body| has(body, b"cemi") && has(body, &octets)));
        assert!(has(packets[2], b"Connection lost") && has(packets[2], &[4, 0, 8, 0, 3, 0, 0, 0]));
        assert!(!has(packets[1], b"Connection lost"));
    }
}
