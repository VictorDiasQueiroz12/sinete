//! Small date helpers for the screens, without a time-zone database.
//!
//! The service sends RFC 3339 timestamps with an offset. "Today" is decided
//! in that offset, so a 22:00 use in São Paulo (`-03:00`) is still today
//! even though it is already tomorrow in UTC.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::strings::Lang;

const DAY: i64 = 86_400;

/// Seconds since the Unix epoch (negative before it).
fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Civil date of a day count since 1970-01-01 (H. Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    // `d` is in 1..=31 and `m` in 1..=12 by construction.
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// The parts of an RFC 3339 timestamp the screens need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stamp {
    /// Local date in the timestamp's offset.
    pub(crate) date: (i64, u32, u32),
    /// `HH:MM`, local to the timestamp's offset.
    pub(crate) time: String,
    /// Offset from UTC in seconds.
    pub(crate) offset: i64,
}

fn number<T: std::str::FromStr>(s: &str, range: std::ops::Range<usize>) -> Option<T> {
    let part = s.get(range)?;
    if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

/// Parses `YYYY-MM-DDTHH:MM[:SS[.fff]](Z|±HH:MM)`.
pub(crate) fn parse(ts: &str) -> Option<Stamp> {
    let year: i64 = number(ts, 0..4)?;
    let month: u32 = number(ts, 5..7)?;
    let day: u32 = number(ts, 8..10)?;
    let hour: u32 = number(ts, 11..13)?;
    let minute: u32 = number(ts, 14..16)?;
    if ts.get(4..5) != Some("-")
        || ts.get(7..8) != Some("-")
        || !matches!(ts.get(10..11), Some("T" | "t" | " "))
        || ts.get(13..14) != Some(":")
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
    {
        return None;
    }
    let zone = ts
        .get(16..)?
        .trim_start_matches(|c: char| c == ':' || c == '.' || c.is_ascii_digit());
    let offset = match zone {
        "Z" | "z" => 0,
        _ => {
            let sign = match zone.get(0..1)? {
                "+" => 1,
                "-" => -1,
                _ => return None,
            };
            let h: i64 = number(zone, 1..3)?;
            let m: i64 = number(zone, 4..6)?;
            if zone.len() != 6 || zone.get(3..4) != Some(":") {
                return None;
            }
            sign * (h * 3600 + m * 60)
        }
    };
    Some(Stamp {
        date: (year, month, day),
        time: format!("{hour:02}:{minute:02}"),
        offset,
    })
}

/// Whether `stamp` falls on the same calendar day as `now`, both seen in
/// the stamp's own offset.
pub(crate) fn is_today(stamp: &Stamp, now: SystemTime) -> bool {
    civil_from_days((unix_secs(now) + stamp.offset).div_euclid(DAY)) == stamp.date
}

/// The next UTC midnight after `now`. "Until the end of the day" uses it:
/// in Brazil (UTC−3) that is 21:00, so a remembered choice never outlives
/// the local day.
pub(crate) fn end_of_utc_day(now: SystemTime) -> SystemTime {
    let next = (unix_secs(now).div_euclid(DAY) + 1) * DAY;
    UNIX_EPOCH + Duration::from_secs(u64::try_from(next).unwrap_or(0))
}

/// `YYYY-MM-DD` as the language writes short dates (`DD/MM/YYYY` in
/// Portuguese and Spanish). Anything else is returned unchanged.
pub(crate) fn short_date(lang: Lang, iso: &str) -> String {
    match (lang, iso.get(0..4), iso.get(5..7), iso.get(8..10)) {
        (Lang::PtBr | Lang::Es, Some(y), Some(m), Some(d)) if iso.len() == 10 => {
            format!("{d}/{m}/{y}")
        }
        _ => iso.to_owned(),
    }
}

/// The date of `secs` seconds since the epoch (UTC), as the language writes
/// it: `DD/MM/YYYY` in Portuguese and Spanish, `YYYY-MM-DD` in English.
pub(crate) fn unix_date(lang: Lang, secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(DAY));
    match lang {
        Lang::PtBr | Lang::Es => format!("{d:02}/{m:02}/{y:04}"),
        Lang::En => format!("{y:04}-{m:02}-{d:02}"),
    }
}

/// `DD/MM` (or `MM-DD` in English) of a parsed stamp.
pub(crate) fn day_month(lang: Lang, stamp: &Stamp) -> String {
    let (_, m, d) = stamp.date;
    match lang {
        Lang::PtBr | Lang::Es => format!("{d:02}/{m:02}"),
        Lang::En => format!("{m:02}-{d:02}"),
    }
}

/// A remaining time for the screen, rounded down to the minute:
/// `7 h 05 min`, `12 min`, or `< 1 min`.
pub(crate) fn duration_label(left: Duration) -> String {
    let minutes = left.as_secs() / 60;
    match (minutes / 60, minutes % 60) {
        (0, 0) => "< 1 min".to_owned(),
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes:02} min"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unix_date_follows_the_language() {
        use super::unix_date;
        use crate::strings::Lang;
        // 2026-12-31 12:00 UTC.
        let secs = 1_798_718_400;
        assert_eq!(unix_date(Lang::PtBr, secs), "31/12/2026");
        assert_eq!(unix_date(Lang::Es, secs), "31/12/2026");
        assert_eq!(unix_date(Lang::En, secs), "2026-12-31");
    }

    #[test]
    fn duration_label_rounds_down_to_the_minute() {
        use super::duration_label;
        use std::time::Duration;
        assert_eq!(duration_label(Duration::from_secs(59)), "< 1 min");
        assert_eq!(duration_label(Duration::from_secs(60)), "1 min");
        assert_eq!(duration_label(Duration::from_secs(3599)), "59 min");
        assert_eq!(duration_label(Duration::from_hours(8)), "8 h 00 min");
        assert_eq!(
            duration_label(Duration::from_secs(7 * 3600 + 5 * 60 + 59)),
            "7 h 05 min"
        );
    }

    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        // 2026-11-27 is day 20_784.
        assert_eq!(civil_from_days(20_784), (2026, 11, 27));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn parses_rfc3339() {
        let s = parse("2026-11-27T09:33:12.5-03:00").unwrap();
        assert_eq!(s.date, (2026, 11, 27));
        assert_eq!(s.time, "09:33");
        assert_eq!(s.offset, -3 * 3600);
        assert_eq!(parse("2026-11-27T09:33:00Z").unwrap().offset, 0);
        for bad in [
            "",
            "2026-11-27",
            "2026-13-27T09:33:00Z",
            "2026-11-27T25:00:00Z",
            "2026-11-27T09:33:00",
            "2026-11-27T09:33:00+0300",
            "x026-11-27T09:33:00Z",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn today_is_decided_in_the_stamps_offset() {
        // 2026-11-28T00:30Z is still 2026-11-27 21:30 in São Paulo.
        let now = at(20_785 * 86_400 + 30 * 60);
        assert!(is_today(&parse("2026-11-27T21:00:00-03:00").unwrap(), now));
        assert!(!is_today(&parse("2026-11-27T21:00:00Z").unwrap(), now));
        assert!(is_today(&parse("2026-11-28T00:10:00Z").unwrap(), now));
    }

    #[test]
    fn end_of_day_is_the_next_utc_midnight() {
        assert_eq!(end_of_utc_day(at(20_419 * 86_400 + 5)), at(20_420 * 86_400));
        assert_eq!(end_of_utc_day(at(20_419 * 86_400)), at(20_420 * 86_400));
    }

    #[test]
    fn formats_short_dates() {
        assert_eq!(short_date(Lang::PtBr, "2027-03-02"), "02/03/2027");
        assert_eq!(short_date(Lang::En, "2027-03-02"), "2027-03-02");
        assert_eq!(short_date(Lang::PtBr, "soon"), "soon");
    }
}
