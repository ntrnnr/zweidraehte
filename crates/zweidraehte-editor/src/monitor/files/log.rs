//! The XML telegram log, `http://knx.org/xml/telegrams/01`.
//!
//! ```text
//! recording            log
//! Connected            RecordStart, with interface, mode and medium
//! Frame                Telegram, with its cEMI message in RawData
//! FramesLost           RoutingLost
//! Disconnected         Connection State="Lost"
//! ```
//!
//! Some things have no place in it:
//!
//! - Why a connection got lost is not kept.
//! - `RoutingLost` needs a number. It is 0 where the interface gave none.
//! - A telegram does not say its medium. It is that of the `RecordStart` before
//!   it, so one is added where that entry was dropped from the recording.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::SystemTime;

use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, Event as Xml};
use quick_xml::{Reader, Writer};
use time::format_description::well_known::{Iso8601, Rfc3339};
use time::{OffsetDateTime, PrimitiveDateTime};
use zweidraehte_client::{BusError, BusMedium, CaptureMode};
use zweidraehte_proto::encoding::cemi::CemiMessageCode;

use super::{CaptureFileError, Opened};
use crate::monitor::recording::{Entry, Event, Frame, Recording, Source};

const NAMESPACE: &str = "http://knx.org/xml/telegrams/01";
const ROOT: &str = "CommunicationLog";

/// The `ConnectionName` of our own frames. Every entry can have one, and they
/// are from another connection than the rest.
const OWN_CONNECTION: &str = "zweidraehte: own operation";

// ================================================================================
// Writing
// ================================================================================

pub(super) fn write(recording: &Recording) -> String {
    let mut writer = Writer::new_with_indent(Vec::new(), b' ', 2);
    let mut write = |event: Xml<'_>| writer.write_event(event).expect("a vector takes everything");

    write(Xml::Decl(BytesDecl::new("1.0", Some("utf-8"), None)));
    write(Xml::Start(BytesStart::new(ROOT).with_attributes([("xmlns", NAMESPACE)])));

    // What a reader takes the medium of the next frame to be.
    let mut medium = None;
    for Entry { time, event } in recording {
        match event {
            Event::Connected(source) => {
                medium = source.medium;
                write(Xml::Empty(record_start(*time, Some(&source.interface), source.mode, medium)));
            }
            Event::Frame(frame) => {
                // Ours are never raw, and can be read without it.
                if !frame.is_own && frame.medium != medium {
                    medium = frame.medium;
                    let is_raw = frame.octets.first() == Some(&CemiMessageCode::LBusmonInd.into());
                    let mode = if is_raw { CaptureMode::BusMonitor } else { CaptureMode::Telegrams };
                    write(Xml::Empty(record_start(*time, None, mode, medium)));
                }
                write(Xml::Empty(telegram(*time, frame)));
            }
            Event::FramesLost(count) => {
                let mut lost = element("RoutingLost", *time);
                lost.push_attribute(("DeviceState", "0"));
                lost.push_attribute(("LostMessages", count.unwrap_or(0).to_string().as_str()));
                write(Xml::Empty(lost));
            }
            Event::Disconnected(_) => {
                let mut connection = element("Connection", *time);
                connection.push_attribute(("State", "Lost"));
                write(Xml::Empty(connection));
            }
        }
    }

    write(Xml::End(BytesEnd::new(ROOT)));
    let mut log = String::from_utf8(writer.into_inner()).expect("only strings were written");
    log.push('\n');

    log
}

fn element(name: &'static str, time: SystemTime) -> BytesStart<'static> {
    // Others count in units of 100 ns, and may refuse more digits.
    let time = OffsetDateTime::from(time);
    let time = time.replace_nanosecond(time.nanosecond() / 100 * 100).expect("it is less than before");
    let time = time.format(&Rfc3339).expect("the year has four digits");

    BytesStart::new(name).with_attributes([("Timestamp", time.as_str())])
}

fn record_start(
    time: SystemTime,
    interface: Option<&str>,
    mode: CaptureMode,
    medium: Option<BusMedium>,
) -> BytesStart<'static> {
    let mut start = element("RecordStart", time);
    if let Some(interface) = interface {
        start.push_attribute(("ConnectionName", interface));
    }
    start.push_attribute(("Mode", match mode {
        CaptureMode::Telegrams => "LinkLayer",
        CaptureMode::BusMonitor => "Busmonitor",
    }));
    let medium = medium.and_then(|medium| match medium {
        BusMedium::Tp1 => Some("Tp"),
        BusMedium::Pl110 => Some("Pl"),
        BusMedium::Rf => Some("Rf"),
        BusMedium::Ip => Some("Ip"),
        // The log knows no others.
        _ => None,
    });
    if let Some(medium) = medium {
        start.push_attribute(("MediumType", medium));
    }

    start
}

fn telegram(time: SystemTime, frame: &Frame) -> BytesStart<'static> {
    let mut telegram = element("Telegram", time);
    if frame.is_own {
        telegram.push_attribute(("ConnectionName", OWN_CONNECTION));
    }
    if let Some(&code) = frame.octets.first() {
        telegram.push_attribute(("Service", CemiMessageCode::from(code).to_string().as_str()));
    }
    telegram.push_attribute(("FrameFormat", "CommonEmi"));
    let octets: String = frame.octets.iter().map(|octet| format!("{octet:02X}")).collect();
    telegram.push_attribute(("RawData", octets.as_str()));

    telegram
}

// ================================================================================
// Reading
// ================================================================================

pub(super) fn read(log: &str, limit: usize) -> Result<Opened, CaptureFileError> {
    let mut reader = Reader::from_str(log.trim_start_matches('\u{FEFF}'));
    let mut entries = Entries { recording: Recording::new(limit), source: None, is_new: false, skipped: 0 };
    let mut is_inside = false;

    loop {
        let position = reader.buffer_position();
        let damaged = |reason: String| CaptureFileError::Damaged { position, reason };
        let event = reader.read_event();

        // Until the root is there it may be any kind of file.
        if !is_inside {
            match event {
                Ok(Xml::Start(root)) if root.local_name().as_ref() == ROOT.as_bytes() => is_inside = true,
                Ok(Xml::Empty(root)) if root.local_name().as_ref() == ROOT.as_bytes() => break,
                Ok(Xml::Decl(_) | Xml::Comment(_) | Xml::Text(_) | Xml::PI(_) | Xml::DocType(_)) => {}
                _ => return Err(CaptureFileError::NotALog),
            }
            continue;
        }

        match event.map_err(|error| damaged(error.to_string()))? {
            Xml::Start(element) | Xml::Empty(element) => entries.take(&element).map_err(damaged)?,
            Xml::End(end) if end.local_name().as_ref() == ROOT.as_bytes() => break,
            Xml::Eof => return Err(damaged("its end is missing".to_owned())),
            _ => {}
        }
    }

    Ok(Opened { recording: entries.recording, skipped: entries.skipped })
}

struct Entries {
    recording: Recording,
    source: Option<Source>,
    /// Nothing came after `source` yet.
    is_new: bool,
    skipped: usize,
}

impl Entries {
    fn take(&mut self, element: &BytesStart<'_>) -> Result<(), String> {
        let attribute = |name: &str| -> Result<Option<Cow<'_, str>>, String> {
            let attribute = element.try_get_attribute(name).map_err(|error| error.to_string())?;

            attribute.map(|found| found.unescape_value().map_err(|error| error.to_string())).transpose()
        };

        let event = match element.local_name().as_ref() {
            b"RecordStart" => {
                let mode = match attribute("Mode")?.as_deref() {
                    Some("Busmonitor") => CaptureMode::BusMonitor,
                    _ => CaptureMode::Telegrams,
                };
                // Without a name, its kind is what there is to tell.
                let interface = attribute("ConnectionName")?.or(attribute("ConnectorType")?).unwrap_or_default();
                let mut source = Source::new(interface, mode);
                source.medium = match attribute("MediumType")?.as_deref() {
                    Some("Tp") => Some(BusMedium::Tp1),
                    Some("Pl") => Some(BusMedium::Pl110),
                    Some("Rf") => Some(BusMedium::Rf),
                    Some("Ip") => Some(BusMedium::Ip),
                    // TODO: Tell the medium of raw frames by their contents.
                    // Until then they are octets.
                    _ => None,
                };
                self.source = Some(source.clone());

                Event::Connected(source)
            }
            b"Connection" => match attribute("State")?.as_deref() {
                Some("Lost") => Event::Disconnected(Arc::new(BusError::Disconnected)),
                Some("Established") if self.is_new => return Ok(()),
                Some("Established") => {
                    let source = self.source.clone();
                    Event::Connected(source.unwrap_or_else(|| Source::new("", CaptureMode::Telegrams)))
                }
                state => return Err(format!("no state of a connection: {state:?}")),
            },
            b"RoutingLost" => {
                let count = attribute("LostMessages")?.unwrap_or_default();
                let count: u32 = count.parse().map_err(|_| format!("not a number: {count}"))?;

                Event::FramesLost((count > 0).then(|| u16::try_from(count).unwrap_or(u16::MAX)))
            }
            b"Telegram" => {
                let is_cemi = attribute("FrameFormat")?.as_deref() == Some("CommonEmi");
                let Some(octets) = attribute("RawData")?.filter(|octets| is_cemi && !octets.is_empty()) else {
                    // It is in the format of an old interface, which nobody
                    // seems to write any more.
                    self.skipped += 1;
                    return Ok(());
                };
                let octets = octets_of(&octets).ok_or_else(|| format!("no octets: {octets}"))?;
                let medium = self.source.as_ref().and_then(|source| source.medium);
                let is_own = attribute("ConnectionName")?.as_deref() == Some(OWN_CONNECTION);

                Event::Frame(if is_own { Frame::own(octets, medium) } else { Frame::new(octets, medium) })
            }
            // Comments, triggers, busy routers and the end of a recording have
            // no entry of ours.
            _ => return Ok(()),
        };

        let time = attribute("Timestamp")?.ok_or("an entry has no time")?;
        let time = time_of(&time).ok_or_else(|| format!("not a time: {time}"))?;
        self.is_new = matches!(event, Event::Connected(_));
        self.recording.push(Entry { time, event });

        Ok(())
    }
}

fn octets_of(digits: &str) -> Option<Vec<u8>> {
    let digits = digits.chars().map(|digit| digit.to_digit(16)).collect::<Option<Vec<_>>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();

    rest.is_empty().then(|| pairs.iter().map(|[high, low]| (high << 4 | low) as u8).collect())
}

/// A time without an offset is taken for UTC, which is what is written.
fn time_of(text: &str) -> Option<SystemTime> {
    let time = OffsetDateTime::parse(text, &Rfc3339)
        .or_else(|_| PrimitiveDateTime::parse(text, &Iso8601::DEFAULT).map(PrimitiveDateTime::assume_utc));

    time.ok().map(SystemTime::from)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use quickcheck::quickcheck;

    use super::*;

    const TELEGRAM: [u8; 11] = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
    const RAW: [u8; 6] = [0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC];

    fn recording(events: impl IntoIterator<Item = Event>) -> Recording {
        let mut recording = Recording::new(1000);
        for (index, event) in events.into_iter().enumerate() {
            let time = SystemTime::UNIX_EPOCH + Duration::new(1_798_538_531 + index as u64, 353_393_500);
            recording.push(Entry { time, event });
        }

        recording
    }

    fn described(recording: &Recording) -> Vec<String> {
        recording.iter().map(|entry| format!("{entry:?}")).collect()
    }

    fn source(mode: CaptureMode) -> Source {
        Source { medium: Some(BusMedium::Tp1), ..Source::new("Line <1> & \"2\"", mode) }
    }

    #[test]
    fn a_log_has_everything_that_was_recorded() {
        let recording = recording([
            Event::Connected(source(CaptureMode::BusMonitor)),
            Event::Frame(Frame::new(RAW, Some(BusMedium::Tp1))),
            Event::FramesLost(Some(3)),
            Event::FramesLost(None),
            Event::Disconnected(Arc::new(BusError::Disconnected)),
            Event::Connected(source(CaptureMode::Telegrams)),
            Event::Frame(Frame::own(TELEGRAM, Some(BusMedium::Tp1))),
        ]);

        let log = write(&recording);
        assert!(log.contains(
            r#"<Telegram Timestamp="2026-12-29T10:02:12.3533935Z" Service="L_Busmon.ind" FrameFormat="CommonEmi" RawData="2B03030100CC"/>"#
        ), "{log}");

        let opened = read(&log, 1000).expect("it was just written");
        assert_eq!(described(&opened.recording), described(&recording));
        assert_eq!(opened.skipped, 0);
    }

    /// Without the entry of the interface nobody could read a raw frame.
    #[test]
    fn the_medium_is_kept_where_its_entry_was_dropped() {
        let raw = || Event::Frame(Frame::new(RAW, Some(BusMedium::Tp1)));
        let opened = read(&write(&recording([raw(), raw()])), 1000).expect("it was just written").recording;

        let entries: Vec<_> = opened.iter().map(|entry| entry.event.clone()).collect();
        let [Event::Connected(source), Event::Frame(first), Event::Frame(second)] = &entries[..] else {
            panic!("other entries: {entries:?}")
        };
        assert_eq!((source.mode, source.medium), (CaptureMode::BusMonitor, Some(BusMedium::Tp1)));
        assert_eq!([first.medium, second.medium], [Some(BusMedium::Tp1); 2]);
    }

    #[test]
    fn logs_of_others_are_read() {
        let log = "\u{FEFF}<?xml version=\"1.0\" encoding=\"utf-8\"?>
            <CommunicationLog xmlns=\"http://knx.org/xml/telegrams/01\">
              <RecordStart Timestamp=\"2017-12-06T22:27:32+01:00\" Mode=\"LinkLayer\" Host=\"PC\" ConnectorType=\"Usb\" />
              <Connection Timestamp=\"2017-12-06T21:27:32Z\" State=\"Established\" />
              <Comment Timestamp=\"2017-12-06T21:27:32Z\">Light on</Comment>
              <Telegram Timestamp=\"2017-12-06T21:27:32.140603Z\" FrameFormat=\"CommonEmi\" RawData=\"2900bce011050a03010081\" />
              <Telegram Timestamp=\"2017-12-06T21:27:33\" FrameFormat=\"Emi1\" RawData=\"49\" />
              <RecordStop Timestamp=\"2017-12-06T21:33:19.1821145Z\" />
            </CommunicationLog>";
        let opened = read(log, 1000).expect("it is a log");

        assert_eq!(opened.skipped, 1);
        let entries: Vec<_> = opened.recording.iter().collect();
        let [Entry { time: start, event: Event::Connected(source) }, Entry { time, event: Event::Frame(frame) }] =
            entries[..]
        else {
            panic!("other entries: {entries:?}")
        };
        assert_eq!((source.interface.as_str(), source.medium), ("Usb", None));
        assert_eq!(*frame.octets, TELEGRAM);
        assert_eq!(time.duration_since(*start).expect("it is later"), Duration::from_micros(140_603));
    }

    #[test]
    fn only_the_end_of_a_long_log_is_kept() {
        let lost = |count| Event::FramesLost(Some(count));
        let opened = read(&write(&recording((1..=5).map(lost))), 2).expect("it was just written").recording;

        assert_eq!((opened.len(), opened.dropped()), (2, 3));
    }

    #[test]
    fn other_files_and_half_a_log_are_refused() {
        for other in ["", "no xml", "<project/>", "<a><CommunicationLog/></a>"] {
            assert!(matches!(read(other, 10), Err(CaptureFileError::NotALog)), "{other}");
        }

        let log = write(&recording([Event::Frame(Frame::new(TELEGRAM, None))]));
        let half = &log[..log.len() - 10];
        let no_octets = log.replace("RawData=\"29", "RawData=\"2");
        let no_time = log.replace("Timestamp=\"2026", "Timestamp=\"soon");
        for damaged in [half, &no_octets, &no_time] {
            assert!(matches!(read(damaged, 10), Err(CaptureFileError::Damaged { .. })), "{damaged}");
        }
    }

    quickcheck! {
        fn every_frame_is_read_as_it_was_written(octets: Vec<u8>) -> bool {
            let is_empty = octets.is_empty();
            let recording = recording([Event::Frame(Frame::new(octets, None))]);
            let opened = read(&write(&recording), 10).expect("it was just written");

            if is_empty { opened.skipped == 1 } else { described(&opened.recording) == described(&recording) }
        }
    }
}
