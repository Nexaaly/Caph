//! Calendar conversion on std only: HTTP dates (RFC 9110 section 5.6.7) and
//! RFC 3339 timestamps (written for logs, read from ACME objects).
//!
//! The day-count arithmetic is Howard Hinnant's `civil_from_days` and
//! `days_from_civil`, valid for the full proleptic Gregorian range we need.

use std::{
    cell::RefCell,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DAY_NAMES: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]; // 1970-01-01 was a Thursday
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    }
}

/// Current wall-clock time as whole Unix epoch seconds.
#[inline]
pub fn unix_seconds_now() -> i64 {
    unix_seconds(SystemTime::now())
}

pub fn civil_from_unix(seconds: i64) -> Civil {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    Civil {
        year,
        month,
        day,
        hour: rem / 3600,
        minute: rem / 60 % 60,
        second: rem % 60,
    }
}

pub fn unix_from_civil(c: &Civil) -> i64 {
    let year = c.year - i64::from(c.month <= 2);
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let month = i64::from(c.month);
    let doy =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(c.day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(c.hour) * 3600 + i64::from(c.minute) * 60 + i64::from(c.second)
}

/// Minimum Unix epoch timestamp representable as a 4-digit-year IMF-fixdate
/// (`Sat, 01 Jan 0000 00:00:00 GMT`).
const HTTP_DATE_MIN_UNIX: i64 = -62_167_219_200;
/// Maximum Unix epoch timestamp representable as a 4-digit-year IMF-fixdate
/// (`Fri, 31 Dec 9999 23:59:59 GMT`).
const HTTP_DATE_MAX_UNIX: i64 = 253_402_300_799;

/// Formats `seconds` (Unix epoch) as an IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`)
/// into a 29-byte ASCII buffer with no heap allocation.
///
/// Supported 4-digit proleptic Gregorian range is
/// `-62_167_219_200..=253_402_300_799` (`0000-01-01T00:00:00Z` through
/// `9999-12-31T23:59:59Z`). Timestamps outside this range are clamped before
/// calendar conversion so the emitted weekday and date remain calendar
/// consistent.
pub fn http_date_bytes(seconds: i64) -> [u8; 29] {
    let seconds = seconds.clamp(HTTP_DATE_MIN_UNIX, HTTP_DATE_MAX_UNIX);
    let c = civil_from_unix(seconds);
    let weekday = DAY_NAMES[seconds.div_euclid(86_400).rem_euclid(7) as usize].as_bytes();
    let month = MONTH_NAMES[c.month as usize - 1].as_bytes();
    let year = c.year as u32;
    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    out[0..3].copy_from_slice(weekday);
    out[5] = b'0' + (c.day / 10) as u8;
    out[6] = b'0' + (c.day % 10) as u8;
    out[8..11].copy_from_slice(month);
    out[12] = b'0' + (year / 1000) as u8;
    out[13] = b'0' + ((year / 100) % 10) as u8;
    out[14] = b'0' + ((year / 10) % 10) as u8;
    out[15] = b'0' + (year % 10) as u8;
    out[17] = b'0' + (c.hour / 10) as u8;
    out[18] = b'0' + (c.hour % 10) as u8;
    out[20] = b'0' + (c.minute / 10) as u8;
    out[21] = b'0' + (c.minute % 10) as u8;
    out[23] = b'0' + (c.second / 10) as u8;
    out[24] = b'0' + (c.second % 10) as u8;
    out
}

struct CachedHttpDate {
    seconds: i64,
    line: [u8; 37],
}

thread_local! {
    static CACHED_HTTP_DATE: RefCell<CachedHttpDate> = const {
        RefCell::new(CachedHttpDate {
            seconds: 0,
            line: *b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n",
        })
    };
}

#[cold]
#[inline(never)]
fn refresh_http_date(cache: &mut CachedHttpDate, seconds: i64) {
    cache.line[6..35].copy_from_slice(&http_date_bytes(seconds));
    cache.seconds = seconds;
}

/// Appends `epoch_secs` (Unix epoch seconds) as a preformatted HTTP/1.1 `date`
/// header line (`date: Sun, 06 Nov 1994 08:49:37 GMT\r\n`, 37 bytes) directly
/// into `out`, using the thread-local 1-second cache with zero `SystemTime::now()`
/// syscall and zero heap allocation (when `out` has capacity).
///
/// Keyed by exact equality on `epoch_secs`, so both forward second rollovers
/// and backward clock adjustments refresh immediately. Values outside
/// `-62_167_219_200..=253_402_300_799` clamp to that 4-digit year range before
/// calendar conversion.
#[inline]
pub fn append_http_date_header_line_for_epoch(epoch_secs: i64, out: &mut Vec<u8>) {
    CACHED_HTTP_DATE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.seconds != epoch_secs {
            refresh_http_date(&mut cache, epoch_secs);
        }
        out.extend_from_slice(&cache.line);
    });
}

/// Formats `epoch_secs` (Unix epoch seconds) as a preformatted HTTP/1.1 `date`
/// header line (`date: Sun, 06 Nov 1994 08:49:37 GMT\r\n`, 37 bytes) using the
/// thread-local 1-second cache with zero `SystemTime::now()` syscall.
///
/// Values outside `-62_167_219_200..=253_402_300_799` clamp to that 4-digit
/// year range before calendar conversion.
#[inline]
pub fn http_date_header_line_for_epoch(epoch_secs: i64) -> [u8; 37] {
    CACHED_HTTP_DATE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.seconds != epoch_secs {
            refresh_http_date(&mut cache, epoch_secs);
        }
        cache.line
    })
}

/// Appends the current time as a preformatted HTTP/1.1 `date` header line
/// (`date: Sun, 06 Nov 1994 08:49:37 GMT\r\n`, 37 bytes) directly into `out`,
/// cached per thread for the current second with zero heap allocation (when
/// `out` has capacity) and a single copy straight into `out`.
#[inline]
pub fn append_http_date_header_line(out: &mut Vec<u8>) {
    append_http_date_header_line_for_epoch(unix_seconds_now(), out);
}

/// Current time as a preformatted HTTP/1.1 `date` header line
/// (`date: Sun, 06 Nov 1994 08:49:37 GMT\r\n`, 37 bytes), cached per thread
/// for the current second with zero heap allocation.
#[inline]
pub fn http_date_header_line() -> [u8; 37] {
    http_date_header_line_for_epoch(unix_seconds_now())
}

/// Current time as an IMF-fixdate, cached per thread for the current second so
/// high-throughput response paths avoid calendar math and heap allocation.
#[inline]
pub fn http_date_now() -> [u8; 29] {
    let line = http_date_header_line_for_epoch(unix_seconds_now());
    line[6..35].try_into().expect("29-byte IMF-fixdate")
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`, the only format a sender may generate.
pub fn http_date(time: SystemTime) -> String {
    let seconds = unix_seconds(time);
    let c = civil_from_unix(seconds);
    let weekday = DAY_NAMES[seconds.div_euclid(86_400).rem_euclid(7) as usize];
    format!(
        "{weekday}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        c.day,
        MONTH_NAMES[c.month as usize - 1],
        c.year,
        c.hour,
        c.minute,
        c.second
    )
}

/// Parses IMF-fixdate. The obsolete RFC 850 and asctime forms are rejected:
/// they only matter for conditional requests, where a miss is harmless.
pub fn parse_http_date(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    if b.len() != 29 || &b[3..5] != b", " || &b[25..] != b" GMT" {
        return None;
    }
    if !DAY_NAMES.iter().any(|d| d.as_bytes() == &b[..3]) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        let mut v = 0u32;
        for &d in &b[range] {
            if !d.is_ascii_digit() {
                return None;
            }
            v = v * 10 + u32::from(d - b'0');
        }
        Some(v)
    };
    if b[7] != b' ' || b[11] != b' ' || b[16] != b' ' || b[19] != b':' || b[22] != b':' {
        return None;
    }
    let month = MONTH_NAMES.iter().position(|m| m.as_bytes() == &b[8..11])? as u32 + 1;
    let civil = Civil {
        day: num(5..7)?,
        month,
        year: i64::from(num(12..16)?),
        hour: num(17..19)?,
        minute: num(20..22)?,
        second: num(23..25)?,
    };
    if civil.day == 0 || civil.day > 31 || civil.hour > 23 || civil.minute > 59 || civil.second > 60
    {
        return None;
    }
    // RFC 9110 section 5.6.7 allows leap second 60; validate the calendar date
    // at second 59 (matching parse_rfc3339) so 23:59:60 does not fail the day check.
    let seconds = unix_from_civil(&Civil {
        second: civil.second.min(59),
        ..civil
    });
    if civil_from_unix(seconds).day != civil.day {
        return None; // e.g. 31 Feb
    }
    let seconds = seconds + i64::from(civil.second == 60);
    u64::try_from(seconds)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

/// `2026-09-28T19:58:21.123Z`, millisecond precision in UTC.
pub fn rfc3339_millis(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let c = civil_from_unix(since.as_secs() as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        c.year,
        c.month,
        c.day,
        c.hour,
        c.minute,
        c.second,
        since.subsec_millis()
    )
}

/// Parses an RFC 3339 `date-time` (section 5.6): `2026-10-02T17:32:49Z`,
/// with optional fractional seconds and a `Z` or `+hh:mm`/`-hh:mm` offset.
/// `T` and `Z` may be lowercase (the section 5.6 note). A leap second (`:60`)
/// counts as the first second of the next minute. Times before 1970 are
/// rejected: nothing we read (ACME windows, expiry dates) predates it.
pub fn parse_rfc3339(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    let num = |range: std::ops::Range<usize>| -> Option<u32> {
        b.get(range)?.iter().try_fold(0u32, |n, &d| {
            d.is_ascii_digit().then(|| n * 10 + u32::from(d - b'0'))
        })
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let civil = Civil {
        year: i64::from(num(0..4)?),
        month: num(5..7)?,
        day: num(8..10)?,
        hour: num(11..13)?,
        minute: num(14..16)?,
        second: num(17..19)?,
    };
    if !(1..=12).contains(&civil.month)
        || civil.day == 0
        || civil.hour > 23
        || civil.minute > 59
        || civil.second > 60
    {
        return None;
    }
    let mut rest = &b[19..];
    let mut nanos = 0u32;
    if let Some(fraction) = rest.strip_prefix(b".") {
        let digits = fraction.iter().take_while(|d| d.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        for (i, &d) in fraction[..digits].iter().enumerate().take(9) {
            nanos += u32::from(d - b'0') * 10u32.pow(8 - i as u32);
        }
        rest = &fraction[digits..];
    }
    let offset: i64 = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let two = |a: u8, b: u8| {
                (a.is_ascii_digit() && b.is_ascii_digit())
                    .then(|| i64::from(a - b'0') * 10 + i64::from(b - b'0'))
            };
            let (hours, minutes) = (two(*h1, *h2)?, two(*m1, *m2)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'-' { -offset } else { offset }
        }
        _ => return None,
    };
    let local = unix_from_civil(&Civil {
        second: civil.second.min(59),
        ..civil
    });
    if civil_from_unix(local).day != civil.day {
        return None; // e.g. February 30th
    }
    let seconds = local + i64::from(civil.second == 60) - offset;
    u64::try_from(seconds)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::new(s, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn formats_the_rfc_9110_example() {
        assert_eq!(http_date(at(784_111_777)), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn round_trips_across_leap_years_and_centuries() {
        for seconds in [
            0,
            951_782_400,
            4_107_542_400,
            1_790_000_000,
            253_402_300_799,
        ] {
            let text = http_date(at(seconds));
            assert_eq!(parse_http_date(&text), Some(at(seconds)), "{text}");
        }
        assert_eq!(http_date(at(951_782_400)), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn rejects_malformed_dates() {
        for bad in [
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 31 Feb 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 25:49:37 GMT",
            "Xyz, 06 Nov 1994 08:49:37 GMT",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
        assert_eq!(
            parse_http_date("Mon, 31 Dec 1990 23:59:60 GMT"),
            parse_http_date("Tue, 01 Jan 1991 00:00:00 GMT"),
            "leap second"
        );
    }

    #[test]
    fn formats_rfc3339_with_millis() {
        let t = at(1_790_000_000) + Duration::from_millis(42);
        assert_eq!(rfc3339_millis(t), "2026-09-21T14:13:20.042Z");
        assert_eq!(parse_rfc3339("2026-09-21T14:13:20.042Z"), Some(t));
    }

    #[test]
    fn parses_the_rfc_3339_examples() {
        // RFC 3339 section 5.8.
        assert_eq!(
            parse_rfc3339("1985-04-12T23:20:50.52Z"),
            Some(at(482_196_050) + Duration::from_millis(520))
        );
        assert_eq!(
            parse_rfc3339("1996-12-19T16:39:57-08:00"),
            parse_rfc3339("1996-12-20T00:39:57Z")
        );
        assert_eq!(
            parse_rfc3339("1990-12-31T23:59:60Z"),
            parse_rfc3339("1991-01-01T00:00:00Z"),
            "leap second"
        );
        assert_eq!(
            parse_rfc3339("1990-12-31T15:59:60-08:00"),
            parse_rfc3339("1991-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_rfc3339("2026-10-02t17:32:49z"),
            Some(at(1_790_962_369)),
            "lowercase t and z"
        );
        assert_eq!(
            parse_rfc3339("2026-10-02T17:32:49.123456789123Z"),
            Some(at(1_790_962_369) + Duration::from_nanos(123_456_789)),
            "digits past nanoseconds are dropped"
        );
    }

    #[test]
    fn rejects_malformed_rfc3339() {
        for bad in [
            "",
            "2026-10-02",
            "2026-10-02 17:32:49Z",
            "2026-10-02T17:32:49",
            "2026-10-02T17:32:49.Z",
            "2026-10-02T17:32:49+0200",
            "2026-10-02T17:32:49+24:00",
            "2026-02-30T17:32:49Z",
            "2026-13-02T17:32:49Z",
            "2026-10-02T24:00:00Z",
            "2026-10-02T17:32:49Zjunk",
            "1969-12-31T23:59:59Z",
            "+026-10-02T17:32:49Z",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn http_date_bytes_known_vectors_and_now_is_valid() {
        // Independent IMF-fixdate vectors (RFC 9110 section 5.6.7), verified
        // against Gregorian calendar rules: Unix epoch, leap day 2024-02-29,
        // leap century 2000-02-29, non-leap century 2100-03-01, and midnight
        // 23:59:59 -> 00:00:00 rollovers.
        let vectors: &[(i64, &[u8; 29])] = &[
            (0, b"Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, b"Sun, 06 Nov 1994 08:49:37 GMT"),
            // Leap century 2000 (divisible by 400): Feb 28 -> Feb 29 -> Mar 01.
            (951_782_399, b"Mon, 28 Feb 2000 23:59:59 GMT"),
            (951_782_400, b"Tue, 29 Feb 2000 00:00:00 GMT"),
            (951_868_799, b"Tue, 29 Feb 2000 23:59:59 GMT"),
            (951_868_800, b"Wed, 01 Mar 2000 00:00:00 GMT"),
            // Leap day 2024-02-29 and midnight rollovers.
            (1_709_164_799, b"Wed, 28 Feb 2024 23:59:59 GMT"),
            (1_709_164_800, b"Thu, 29 Feb 2024 00:00:00 GMT"),
            (1_709_210_096, b"Thu, 29 Feb 2024 12:34:56 GMT"),
            (1_709_251_199, b"Thu, 29 Feb 2024 23:59:59 GMT"),
            (1_709_251_200, b"Fri, 01 Mar 2024 00:00:00 GMT"),
            // Non-leap century 2100 (divisible by 100, not 400): Feb 28 -> Mar 01.
            (4_107_542_399, b"Sun, 28 Feb 2100 23:59:59 GMT"),
            (4_107_542_400, b"Mon, 01 Mar 2100 00:00:00 GMT"),
            (253_402_300_799, b"Fri, 31 Dec 9999 23:59:59 GMT"),
        ];
        for &(secs, expected) in vectors {
            let got = http_date_bytes(secs);
            assert_eq!(
                &got,
                expected,
                "secs={secs}: got {:?}",
                std::str::from_utf8(&got)
            );
            assert_eq!(got.as_slice(), http_date(at(secs as u64)).as_bytes());
            assert_eq!(
                parse_http_date(std::str::from_utf8(&got).unwrap()),
                Some(at(secs as u64)),
                "round-trip secs={secs}"
            );
        }

        let before = unix_seconds(SystemTime::now());
        let now_bytes = http_date_now();
        let again = http_date_now();
        let after = unix_seconds(SystemTime::now());

        for sample in [now_bytes, again] {
            let text = std::str::from_utf8(&sample).unwrap();
            let parsed = parse_http_date(text).expect("valid IMF-fixdate");
            let parsed_secs = unix_seconds(parsed);
            assert!(
                (before..=after).contains(&parsed_secs),
                "http_date_now() {text} outside [{before}, {after}]"
            );
            assert_eq!(sample, http_date_bytes(parsed_secs));
        }
    }

    #[test]
    fn http_date_header_line_matches_formatted_date_exactly() {
        let before = unix_seconds(SystemTime::now());
        let first = http_date_header_line();
        let second = http_date_header_line();
        let after = unix_seconds(SystemTime::now());

        for line in [first, second] {
            assert_eq!(line.len(), 37);
            assert_eq!(&line[..6], b"date: ");
            assert_eq!(&line[35..], b"\r\n");
            let date_str = std::str::from_utf8(&line[6..35]).expect("ASCII IMF-fixdate");
            let parsed = parse_http_date(date_str).expect("valid IMF-fixdate");
            let parsed_secs = unix_seconds(parsed);
            assert!(
                (before..=after).contains(&parsed_secs),
                "http_date_header_line() {date_str} outside [{before}, {after}]"
            );
            let expected = format!("date: {}\r\n", http_date(at(parsed_secs as u64)));
            assert_eq!(line.as_slice(), expected.as_bytes());
        }

        // Verify shared 1-second cache consistency across all three helpers within
        // a single clock second (retry once if a second boundary rolled over).
        for _ in 0..2 {
            let s0 = unix_seconds(SystemTime::now());
            let line = http_date_header_line();
            let now = http_date_now();
            let mut appended = Vec::with_capacity(64);
            appended.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            let cap = appended.capacity();
            let ptr = appended.as_ptr();
            append_http_date_header_line(&mut appended);
            let s1 = unix_seconds(SystemTime::now());
            if s0 == s1 {
                assert_eq!(&line[6..35], &now);
                assert_eq!(&appended[..17], b"HTTP/1.1 200 OK\r\n");
                assert_eq!(&appended[17..], &line);
                assert_eq!(appended.capacity(), cap);
                assert_eq!(appended.as_ptr(), ptr);
                return;
            }
        }
    }

    #[test]
    fn append_http_date_header_line_for_epoch_handles_zero_negative_rollover_and_backward_step() {
        let cases: &[(i64, &[u8])] = &[
            (0, b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"),
            (1, b"date: Thu, 01 Jan 1970 00:00:01 GMT\r\n"),
            // Backward adjustment back to epoch 0 and negative timestamps.
            (0, b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"),
            (-1, b"date: Wed, 31 Dec 1969 23:59:59 GMT\r\n"),
            (-86_400, b"date: Wed, 31 Dec 1969 00:00:00 GMT\r\n"),
            // RFC 9110 example + second rollover + backward jump.
            (784_111_777, b"date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"),
            (784_111_777, b"date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"),
            (784_111_778, b"date: Sun, 06 Nov 1994 08:49:38 GMT\r\n"),
            (784_111_776, b"date: Sun, 06 Nov 1994 08:49:36 GMT\r\n"),
            // Midnight rollover on leap day 2024-02-29 -> 2024-03-01 and back.
            (1_709_251_199, b"date: Thu, 29 Feb 2024 23:59:59 GMT\r\n"),
            (1_709_251_200, b"date: Fri, 01 Mar 2024 00:00:00 GMT\r\n"),
            (1_709_251_199, b"date: Thu, 29 Feb 2024 23:59:59 GMT\r\n"),
            // Year 9999 upper bound.
            (253_402_300_799, b"date: Fri, 31 Dec 9999 23:59:59 GMT\r\n"),
        ];

        let mut out = Vec::with_capacity(64);
        let cap = out.capacity();
        let ptr = out.as_ptr();

        for &(epoch_secs, expected) in cases {
            out.clear();
            out.extend_from_slice(b"PRE:");
            append_http_date_header_line_for_epoch(epoch_secs, &mut out);
            assert_eq!(&out[..4], b"PRE:");
            assert_eq!(&out[4..], expected, "epoch_secs={epoch_secs}");
            assert_eq!(
                http_date_header_line_for_epoch(epoch_secs).as_slice(),
                expected,
                "header line helper mismatch for epoch_secs={epoch_secs}"
            );
            assert_eq!(out.capacity(), cap);
            assert_eq!(out.as_ptr(), ptr);
        }

        // Verify extreme negative timestamp (former sentinel value i64::MIN)
        // refreshes cleanly rather than returning a stale cached 1970 value.
        out.clear();
        append_http_date_header_line_for_epoch(i64::MIN, &mut out);
        let mut expected_min = b"date: ".to_vec();
        expected_min.extend_from_slice(&http_date_bytes(i64::MIN));
        expected_min.extend_from_slice(b"\r\n");
        assert_eq!(out, expected_min);

        // Fresh thread starts at epoch 0 and formats epoch 0 without needing refresh.
        std::thread::spawn(|| {
            let mut buf = Vec::with_capacity(64);
            append_http_date_header_line_for_epoch(0, &mut buf);
            assert_eq!(buf, b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn http_date_bytes_clamps_out_of_range_epochs_consistently() {
        const MIN_DATE: &[u8; 29] = b"Sat, 01 Jan 0000 00:00:00 GMT";
        const MAX_DATE: &[u8; 29] = b"Fri, 31 Dec 9999 23:59:59 GMT";

        // Verify the boundary constants match exact proleptic Gregorian endpoints.
        assert_eq!(
            unix_from_civil(&Civil {
                year: 0,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
            }),
            HTTP_DATE_MIN_UNIX
        );
        assert_eq!(
            unix_from_civil(&Civil {
                year: 9999,
                month: 12,
                day: 31,
                hour: 23,
                minute: 59,
                second: 59,
            }),
            HTTP_DATE_MAX_UNIX
        );

        assert_eq!(&http_date_bytes(i64::MIN), MIN_DATE);
        assert_eq!(&http_date_bytes(-62_167_219_201), MIN_DATE);
        assert_eq!(&http_date_bytes(-62_167_219_200), MIN_DATE);
        assert_eq!(&http_date_bytes(253_402_300_799), MAX_DATE);
        assert_eq!(&http_date_bytes(253_402_300_800), MAX_DATE);
        assert_eq!(&http_date_bytes(i64::MAX), MAX_DATE);

        assert_eq!(
            &http_date_header_line_for_epoch(i64::MIN),
            b"date: Sat, 01 Jan 0000 00:00:00 GMT\r\n"
        );
        assert_eq!(
            &http_date_header_line_for_epoch(253_402_300_800),
            b"date: Fri, 31 Dec 9999 23:59:59 GMT\r\n"
        );
        assert_eq!(
            &http_date_header_line_for_epoch(i64::MAX),
            b"date: Fri, 31 Dec 9999 23:59:59 GMT\r\n"
        );
    }
}
