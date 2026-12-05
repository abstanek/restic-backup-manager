//! Standard 5-field cron expression parser and next-run calculator (UTC).
//!
//! Format: `minute hour day-of-month month day-of-week`
//! Also supports standard macros: `@hourly`, `@daily`, `@midnight`, `@weekly`, `@monthly`, `@yearly`, `@annually`.

use anyhow::{Result, anyhow};
use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    doms: BTreeSet<u32>,
    months: BTreeSet<u32>,
    dows: BTreeSet<u32>, // 0 = Sunday .. 6 = Saturday
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("cron expression cannot be empty"));
        }

        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            _ => trimmed,
        };

        let parts: Vec<&str> = expanded.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(anyhow!(
                "expected 5 cron fields (minute hour dom month dow) or a macro (@hourly/@daily/@weekly/@monthly/@yearly), got {} fields",
                parts.len()
            ));
        }

        let minutes = parse_field(parts[0], 0, 59, FieldKind::Numeric)?;
        let hours = parse_field(parts[1], 0, 23, FieldKind::Numeric)?;
        let dom_wildcard = parts[2] == "*" || parts[2] == "?";
        let doms = parse_field(parts[2], 1, 31, FieldKind::Numeric)?;
        let months = parse_field(parts[3], 1, 12, FieldKind::Month)?;
        let dow_wildcard = parts[4] == "*" || parts[4] == "?";
        let dows = parse_field(parts[4], 0, 7, FieldKind::Dow)?;

        Ok(Self {
            minutes,
            hours,
            doms,
            months,
            dows,
            dom_wildcard,
            dow_wildcard,
        })
    }

    /// Compute the next UTC execution time strictly after `after`.
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        // Start at the next whole minute after `after`.
        let mut candidate = Utc
            .with_ymd_and_hms(
                after.year(),
                after.month(),
                after.day(),
                after.hour(),
                after.minute(),
                0,
            )
            .single()?
            + Duration::minutes(1);

        let max_year = after.year() + 5;

        while candidate.year() <= max_year {
            // 1. Match month
            if !self.months.contains(&candidate.month()) {
                let (next_year, next_month) = if candidate.month() == 12 {
                    (candidate.year() + 1, 1)
                } else {
                    (candidate.year(), candidate.month() + 1)
                };
                candidate = Utc.with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0).single()?;
                continue;
            }

            // 2. Match day (standard Vixie cron: if both DOM and DOW are restricted, either matching suffices)
            let dom_ok = self.doms.contains(&candidate.day());
            let dow_num = candidate.weekday().num_days_from_sunday(); // Sun=0..Sat=6
            let dow_ok = self.dows.contains(&dow_num);

            let day_matches = match (self.dom_wildcard, self.dow_wildcard) {
                (true, true) => true,
                (false, true) => dom_ok,
                (true, false) => dow_ok,
                (false, false) => dom_ok || dow_ok,
            };

            if !day_matches {
                candidate = (candidate + Duration::days(1))
                    .date_naive()
                    .and_hms_opt(0, 0, 0)?
                    .and_utc();
                continue;
            }

            // 3. Match hour
            if !self.hours.contains(&candidate.hour()) {
                if let Some(&next_h) = self.hours.range((candidate.hour() + 1)..).next() {
                    candidate = candidate
                        .date_naive()
                        .and_hms_opt(next_h, *self.minutes.iter().next()?, 0)?
                        .and_utc();
                } else {
                    candidate = (candidate + Duration::days(1))
                        .date_naive()
                        .and_hms_opt(0, 0, 0)?
                        .and_utc();
                }
                continue;
            }

            // 4. Match minute
            if !self.minutes.contains(&candidate.minute()) {
                if let Some(&next_m) = self.minutes.range((candidate.minute() + 1)..).next() {
                    candidate = candidate
                        .date_naive()
                        .and_hms_opt(candidate.hour(), next_m, 0)?
                        .and_utc();
                } else {
                    candidate = candidate + Duration::hours(1);
                    candidate = candidate
                        .date_naive()
                        .and_hms_opt(candidate.hour(), 0, 0)?
                        .and_utc();
                }
                continue;
            }

            return Some(candidate);
        }

        None
    }

    pub fn next_n(&self, after: DateTime<Utc>, count: usize) -> Vec<DateTime<Utc>> {
        let mut results = Vec::with_capacity(count);
        let mut cursor = after;
        for _ in 0..count {
            match self.next_after(cursor) {
                Some(next) => {
                    results.push(next);
                    cursor = next;
                }
                None => break,
            }
        }
        results
    }
}

#[derive(Copy, Clone)]
enum FieldKind {
    Numeric,
    Month,
    Dow,
}

fn parse_field(field: &str, min: u32, max: u32, kind: FieldKind) -> Result<BTreeSet<u32>> {
    let mut values = BTreeSet::new();
    for segment in field.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            return Err(anyhow!("empty item in cron field '{field}'"));
        }

        let (range_part, step) = if let Some((left, right)) = segment.split_once('/') {
            let s: u32 = right
                .parse()
                .map_err(|_| anyhow!("invalid step '{right}' in cron field '{field}'"))?;
            if s == 0 {
                return Err(anyhow!("step cannot be 0 in cron field '{field}'"));
            }
            (left, s)
        } else {
            (segment, 1)
        };

        let (start, end) = if range_part == "*" || range_part == "?" {
            (min, if matches!(kind, FieldKind::Dow) { 6 } else { max })
        } else if let Some((a, b)) = range_part.split_once('-') {
            let start = parse_atom(a, min, max, kind)?;
            let end = parse_atom(b, min, max, kind)?;
            if start > end {
                return Err(anyhow!(
                    "range start {start} > end {end} in cron field '{field}'"
                ));
            }
            (start, end)
        } else {
            let single = parse_atom(range_part, min, max, kind)?;
            if segment.contains('/') {
                (single, if matches!(kind, FieldKind::Dow) { 6 } else { max })
            } else {
                (single, single)
            }
        };

        let mut v = start;
        while v <= end {
            let normalized = if matches!(kind, FieldKind::Dow) && v == 7 {
                0
            } else {
                v
            };
            values.insert(normalized);
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }

    if values.is_empty() {
        return Err(anyhow!("cron field '{field}' matched no values"));
    }

    Ok(values)
}

fn parse_atom(s: &str, min: u32, max: u32, kind: FieldKind) -> Result<u32> {
    let upper = s.trim().to_ascii_uppercase();
    let val = match kind {
        FieldKind::Month => match upper.as_str() {
            "JAN" => 1,
            "FEB" => 2,
            "MAR" => 3,
            "APR" => 4,
            "MAY" => 5,
            "JUN" => 6,
            "JUL" => 7,
            "AUG" => 8,
            "SEP" => 9,
            "OCT" => 10,
            "NOV" => 11,
            "DEC" => 12,
            _ => upper
                .parse::<u32>()
                .map_err(|_| anyhow!("invalid month '{s}'"))?,
        },
        FieldKind::Dow => match upper.as_str() {
            "SUN" => 0,
            "MON" => 1,
            "TUE" => 2,
            "WED" => 3,
            "THU" => 4,
            "FRI" => 5,
            "SAT" => 6,
            _ => upper
                .parse::<u32>()
                .map_err(|_| anyhow!("invalid day-of-week '{s}'"))?,
        },
        FieldKind::Numeric => upper
            .parse::<u32>()
            .map_err(|_| anyhow!("invalid cron number '{s}'"))?,
    };

    if val < min || val > max {
        return Err(anyhow!(
            "cron value {val} out of allowed range {min}..={max}"
        ));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    #[test]
    fn parses_step_and_macros() {
        let s = CronSchedule::parse("*/15 * * * *").unwrap();
        let next = s.next_after(utc(2026, 6, 1, 10, 2, 30)).unwrap();
        assert_eq!(next, utc(2026, 6, 1, 10, 15, 0));

        let daily = CronSchedule::parse("@daily").unwrap();
        let next_daily = daily.next_after(utc(2026, 6, 1, 0, 0, 0)).unwrap();
        assert_eq!(next_daily, utc(2026, 6, 2, 0, 0, 0));
    }

    #[test]
    fn named_days_and_months() {
        let s = CronSchedule::parse("30 3 * JAN MON-FRI").unwrap();
        // 2026-01-03 is Saturday -> next weekday is Monday 2026-01-05
        let next = s.next_after(utc(2026, 1, 3, 12, 0, 0)).unwrap();
        assert_eq!(next, utc(2026, 1, 5, 3, 30, 0));
    }

    #[test]
    fn leap_year_feb_29() {
        let s = CronSchedule::parse("0 12 29 2 *").unwrap();
        let next = s.next_after(utc(2026, 1, 1, 0, 0, 0)).unwrap();
        assert_eq!(next, utc(2028, 2, 29, 12, 0, 0));
    }

    #[test]
    fn invalid_expressions_fail() {
        assert!(CronSchedule::parse("").is_err());
        assert!(CronSchedule::parse("* * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
    }
}
