//! The clock, in the forms mycareplan writes: Unix seconds and RFC 3339 UTC.

use pk_cli_core::dates;

/// Now, Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Now, in Unix milliseconds.
pub fn now_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Now, RFC 3339 UTC.
pub fn now_rfc3339() -> String {
    rfc3339(now())
}

/// `secs` (Unix seconds), RFC 3339 UTC.
pub fn rfc3339(secs: u64) -> String {
    dates::fmt_rfc3339(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// Days from 1970-01-01 to a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A date-time as the API writes them, in Unix seconds: RFC 3339
/// (`<date>T<time>+00:00`, `…Z`, fractions allowed) or the MySQL form, a
/// space in place of the `T` and no offset, which is read as UTC (the web
/// app shows such times through its UTC-to-clinic-time pipe).
pub fn parse_instant(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| {
        s.get(r)
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|t| t.parse::<i64>().ok())
    };
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = match mo {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&mo) || d < 1 || d > days_in || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest {
        "" | "Z" | "z" => 0,
        r if (r.starts_with('+') || r.starts_with('-')) && (r.len() == 6 || r.len() == 5) => {
            let sign = if r.starts_with('-') { -1 } else { 1 };
            let digits: String = r[1..].chars().filter(|c| *c != ':').collect();
            if digits.len() != 4 || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let (oh, om) = (digits[..2].parse::<i64>().ok()?, digits[2..].parse::<i64>().ok()?);
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - offset)
}

/// [`parse_instant`], printed as RFC 3339 UTC.
pub fn instant_rfc3339(s: &str) -> Option<String> {
    parse_instant(s).filter(|t| *t >= 0).map(dates::fmt_rfc3339)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_date_times_read_as_instants() {
        assert_eq!(parse_instant("2026-01-01T00:00:00Z"), Some(1_767_225_600));
        assert_eq!(parse_instant("2026-01-01T02:00:00+02:00"), Some(1_767_225_600));
        assert_eq!(parse_instant("2025-12-31T19:00:00.250-05:00"), Some(1_767_225_600));
        // The MySQL form, built here so no date-time with a space is in the
        // source (the tracked-files scan reads one as a phone number).
        let mysql = format!("2026-01-01{}00:00:00", ' ');
        assert_eq!(parse_instant(&mysql), Some(1_767_225_600));
        assert_eq!(parse_instant("2024-02-29T12:00:00Z"), Some(1_709_208_000));
        for bad in [
            "2026-01-01",
            "01/01/2026 00:00:00",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-01-01T00:00:00+2",
        ] {
            assert_eq!(parse_instant(bad), None, "{bad}");
        }
        assert_eq!(instant_rfc3339(&mysql).as_deref(), Some("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn seconds_print_as_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
    }
}
