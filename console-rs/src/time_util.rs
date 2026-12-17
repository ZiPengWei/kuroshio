use std::time::{SystemTime, UNIX_EPOCH};

pub const CST_OFFSET_SEC: i64 = 8 * 3600;

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Howard Hinnant civil-from-days algorithm (UTC/shifted unix seconds -> Y, M, D, h, m, s).
pub fn unix_to_ymdhms(ts: i64, offset_sec: i64) -> (i32, u32, u32, u32, u32, u32) {
    let shifted = ts + offset_sec;
    let days = shifted.div_euclid(86_400);
    let secs = shifted.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    (year, m, d, hour, min, sec)
}

/// Inverse civil-to-unix (shifted by offset_sec).
pub fn ymdhms_to_unix(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32, offset_sec: i64) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days * 86_400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64) - offset_sec
}

pub fn format_ts_cst(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    let (y, m, d, hh, mm, ss) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} CST", y, m, d, hh, mm, ss)
}

pub fn format_ts_cst_min(ts: i64) -> String {
    if ts <= 0 {
        return "-".to_string();
    }
    let (y, m, d, hh, mm, _) = unix_to_ymdhms(ts, CST_OFFSET_SEC);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, hh, mm)
}

pub fn parse_ymdhms_cst(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.len() < 16 {
        return None;
    }
    let year: i32 = t.get(0..4)?.parse().ok()?;
    let month: u32 = t.get(5..7)?.parse().ok()?;
    let day: u32 = t.get(8..10)?.parse().ok()?;
    let hour: u32 = t.get(11..13)?.parse().ok()?;
    let min: u32 = t.get(14..16)?.parse().ok()?;
    let sec: u32 = t.get(17..19).and_then(|v| v.parse().ok()).unwrap_or(0);
    Some(ymdhms_to_unix(year, month, day, hour, min, sec, CST_OFFSET_SEC))
}

/// Parses OpenSSL `notAfter` format, e.g. `Mar 15 04:12:09 2027 GMT`.
pub fn parse_openssl_not_after(raw: &str) -> Option<i64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month = match parts[0].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let hms: Vec<&str> = parts[2].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u32 = hms[0].parse().ok()?;
    let min: u32 = hms[1].parse().ok()?;
    let sec: u32 = hms[2].parse().ok()?;
    let year: i32 = parts[3].parse().ok()?;
    Some(ymdhms_to_unix(year, month, day, hour, min, sec, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_cst_timestamp() {
        let ts = parse_ymdhms_cst("2026-06-15 14:30:45").unwrap();
        assert_eq!(format_ts_cst(ts), "2026-06-15 14:30:45 CST");
        assert_eq!(format_ts_cst_min(ts), "2026-06-15 14:30");
    }

    #[test]
    fn parses_openssl_not_after_gmt() {
        let ts = parse_openssl_not_after("Mar 15 04:12:09 2027 GMT").unwrap();
        assert_eq!(format_ts_cst(ts), "2027-03-15 12:12:09 CST");
    }
}
