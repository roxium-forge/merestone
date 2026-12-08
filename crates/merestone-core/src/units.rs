//! Value formatting. No dependencies, no locale assumptions.
//!
//! Reports are read by humans who are about to move money, so amounts get
//! written out properly: trimmed decimals, thousands separators, and an
//! explicit unit.

/// Format a satoshi amount as BTC, trimming trailing zeros.
///
/// ```
/// # use merestone_core::units::format_sats;
/// assert_eq!(format_sats(0), "0 BTC");
/// assert_eq!(format_sats(100_000_000), "1 BTC");
/// assert_eq!(format_sats(41_250_000_000), "412.5 BTC");
/// ```
pub fn format_sats(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    if frac == 0 {
        return format!("{whole} BTC");
    }
    let mut digits = format!("{frac:08}");
    while digits.ends_with('0') {
        digits.pop();
    }
    format!("{whole}.{digits} BTC")
}

/// Group an integer with thousands separators.
///
/// ```
/// # use merestone_core::units::thousands;
/// assert_eq!(thousands(1000), "1,000");
/// assert_eq!(thousands(36_000), "36,000");
/// ```
// `is_multiple_of` would be neater but needs Rust 1.87; the crate advertises 1.75.
#[allow(clippy::manual_is_multiple_of)]
pub fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Share of `total` represented by `part`, as a percentage with one decimal.
pub fn format_pct(part: u64, total: u64) -> String {
    if total == 0 {
        return "0.0%".to_string();
    }
    format!("{:.1}%", part as f64 / total as f64 * 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sats_round_trip_through_the_decimal_point() {
        assert_eq!(format_sats(0), "0 BTC");
        assert_eq!(format_sats(1), "0.00000001 BTC");
        assert_eq!(format_sats(100_000_000), "1 BTC");
        assert_eq!(format_sats(41_250_000_000), "412.5 BTC");
        assert_eq!(format_sats(95_000_000_000), "950 BTC");
    }

    #[test]
    fn thousands_groups_at_the_right_boundaries() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(36_000), "36,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn percentages_do_not_divide_by_zero() {
        assert_eq!(format_pct(1, 0), "0.0%");
        assert_eq!(format_pct(1, 2), "50.0%");
        assert_eq!(format_pct(9, 10), "90.0%");
    }
}

/// Convert days since the Unix epoch to a civil date, as `(year, month, day)`.
///
/// This is Howard Hinnant's `civil_from_days`. Reports need a date, and pulling
/// a date library into a tool that measures other people's dependencies would be
/// an embarrassing kind of irony.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // day of era, 0..=146096
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // year of era
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // day of year, 0-based
    let mp = (5 * doy + 2) / 153; // month index, March = 0
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Today's date in UTC as `YYYY-MM-DD`.
pub fn today_utc() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (year, month, day) = civil_from_days(seconds / 86_400);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn epoch_is_the_first_of_january_1970() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn known_dates_convert_correctly() {
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        assert_eq!(civil_from_days(20_795), (2026, 12, 8));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29), "leap day");
    }

    #[test]
    fn today_is_a_plausible_iso_date() {
        let today = today_utc();
        assert_eq!(today.len(), 10, "YYYY-MM-DD: {today}");
        assert_eq!(&today[4..5], "-");
        assert_eq!(&today[7..8], "-");
        let year: i32 = today[..4].parse().expect("year");
        assert!(year >= 2026, "unexpected year in {today}");
    }
}
