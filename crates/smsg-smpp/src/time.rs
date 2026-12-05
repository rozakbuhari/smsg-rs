use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Utc};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SmppTimeError {
    #[error("invalid SMPP time length: expected 16 bytes, got {0}")]
    InvalidLength(usize),
    #[error("invalid SMPP time field '{field}': {value}")]
    InvalidField { field: &'static str, value: String },
    #[error("invalid SMPP time direction byte: {0:?} (expected '+', '-', or 'R')")]
    InvalidDirection(char),
    #[error("invalid calendar date/time")]
    InvalidDateTime,
}

/// Parsed SMPP v3.4 time format `YYMMDDhhmmsstnn[+-R]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmppTime {
    Absolute {
        year: u8,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        tenths: u8,
        /// Quarter-hours offset from UTC (`0..=48`).
        quarter_hours: u8,
        /// `true` for `+`, `false` for `-`.
        positive_offset: bool,
    },
    Relative {
        years: u8,
        months: u8,
        days: u8,
        hours: u8,
        minutes: u8,
        seconds: u8,
    },
}

impl SmppTime {
    /// Parses a 16-byte SMPP time string `YYMMDDhhmmsstnn[+-R]`.
    pub fn parse(s: &str) -> Result<Self, SmppTimeError> {
        let bytes = s.as_bytes();
        if bytes.len() != 16 {
            return Err(SmppTimeError::InvalidLength(bytes.len()));
        }

        let yy = parse_2d(&bytes[0..2], "YY")?;
        let mm = parse_2d(&bytes[2..4], "MM")?;
        let dd = parse_2d(&bytes[4..6], "DD")?;
        let hh = parse_2d(&bytes[6..8], "hh")?;
        let mi = parse_2d(&bytes[8..10], "mm")?;
        let ss = parse_2d(&bytes[10..12], "ss")?;
        let t = parse_1d(bytes[12], "t")?;
        let nn = parse_2d(&bytes[13..15], "nn")?;
        let dir = bytes[15] as char;

        match dir {
            '+' | '-' => {
                if !(1..=12).contains(&mm) {
                    return Err(SmppTimeError::InvalidField {
                        field: "MM",
                        value: mm.to_string(),
                    });
                }
                if !(1..=31).contains(&dd) {
                    return Err(SmppTimeError::InvalidField {
                        field: "DD",
                        value: dd.to_string(),
                    });
                }
                if hh > 23 {
                    return Err(SmppTimeError::InvalidField {
                        field: "hh",
                        value: hh.to_string(),
                    });
                }
                if mi > 59 {
                    return Err(SmppTimeError::InvalidField {
                        field: "mm",
                        value: mi.to_string(),
                    });
                }
                if ss > 59 {
                    return Err(SmppTimeError::InvalidField {
                        field: "ss",
                        value: ss.to_string(),
                    });
                }
                if nn > 48 {
                    return Err(SmppTimeError::InvalidField {
                        field: "nn",
                        value: nn.to_string(),
                    });
                }
                // Validate calendar date in 2000..=2099
                let full_year = 2000 + i32::from(yy);
                if NaiveDate::from_ymd_opt(full_year, u32::from(mm), u32::from(dd)).is_none() {
                    return Err(SmppTimeError::InvalidDateTime);
                }
                Ok(Self::Absolute {
                    year: yy,
                    month: mm,
                    day: dd,
                    hour: hh,
                    minute: mi,
                    second: ss,
                    tenths: t,
                    quarter_hours: nn,
                    positive_offset: dir == '+',
                })
            }
            'R' => {
                if hh > 23 || mi > 59 || ss > 59 {
                    return Err(SmppTimeError::InvalidDateTime);
                }
                Ok(Self::Relative {
                    years: yy,
                    months: mm,
                    days: dd,
                    hours: hh,
                    minutes: mi,
                    seconds: ss,
                })
            }
            other => Err(SmppTimeError::InvalidDirection(other)),
        }
    }

    /// Formats as canonical 16-byte SMPP time string `YYMMDDhhmmsstnn[+-R]`.
    pub fn to_smpp_string(&self) -> String {
        self.to_string()
    }

    /// Constructs an absolute SMPP time from a UTC [`DateTime`].
    pub fn from_utc(dt: DateTime<Utc>) -> Self {
        let year = (dt.year().rem_euclid(100)) as u8;
        let tenths = (dt.nanosecond() / 100_000_000).min(9) as u8;
        Self::Absolute {
            year,
            month: dt.month() as u8,
            day: dt.day() as u8,
            hour: dt.hour() as u8,
            minute: dt.minute() as u8,
            second: dt.second() as u8,
            tenths,
            quarter_hours: 0,
            positive_offset: true,
        }
    }

    /// Constructs a relative SMPP time from a [`Duration`] (clamped to 99 days if huge).
    pub fn from_relative_duration(dur: Duration) -> Self {
        let total_secs = dur.as_secs();
        let days = (total_secs / 86_400).min(99) as u8;
        let rem = total_secs % 86_400;
        let hours = (rem / 3_600) as u8;
        let minutes = ((rem % 3_600) / 60) as u8;
        let seconds = (rem % 60) as u8;
        Self::Relative {
            years: 0,
            months: 0,
            days,
            hours,
            minutes,
            seconds,
        }
    }

    /// Converts an [`SmppTime::Absolute`] to `DateTime<Utc>`, interpreting `YY` as `2000 + YY`.
    pub fn to_utc(&self) -> Option<DateTime<Utc>> {
        match *self {
            Self::Absolute {
                year,
                month,
                day,
                hour,
                minute,
                second,
                tenths,
                quarter_hours,
                positive_offset,
            } => {
                let date = NaiveDate::from_ymd_opt(
                    2000 + i32::from(year),
                    u32::from(month),
                    u32::from(day),
                )?;
                let time = NaiveTime::from_hms_milli_opt(
                    u32::from(hour),
                    u32::from(minute),
                    u32::from(second),
                    u32::from(tenths) * 100,
                )?;
                let naive = NaiveDateTime::new(date, time);
                let offset_secs = i32::from(quarter_hours) * 15 * 60;
                let offset = if positive_offset {
                    FixedOffset::east_opt(offset_secs)?
                } else {
                    FixedOffset::west_opt(offset_secs)?
                };
                naive
                    .and_local_timezone(offset)
                    .single()
                    .map(|dt| dt.with_timezone(&Utc))
            }
            Self::Relative { .. } => None,
        }
    }

    /// Approximates a [`SmppTime::Relative`] as a [`Duration`] (365d/yr, 30d/mo).
    pub fn to_relative_duration(&self) -> Option<Duration> {
        match *self {
            Self::Relative {
                years,
                months,
                days,
                hours,
                minutes,
                seconds,
            } => {
                let total_days = u64::from(years) * 365 + u64::from(months) * 30 + u64::from(days);
                let total_secs = total_days * 86_400
                    + u64::from(hours) * 3_600
                    + u64::from(minutes) * 60
                    + u64::from(seconds);
                Some(Duration::from_secs(total_secs))
            }
            Self::Absolute { .. } => None,
        }
    }
}

impl fmt::Display for SmppTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Absolute {
                year,
                month,
                day,
                hour,
                minute,
                second,
                tenths,
                quarter_hours,
                positive_offset,
            } => {
                let sign = if positive_offset { '+' } else { '-' };
                write!(
                    f,
                    "{year:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}{tenths:01}{quarter_hours:02}{sign}"
                )
            }
            Self::Relative {
                years,
                months,
                days,
                hours,
                minutes,
                seconds,
            } => write!(
                f,
                "{years:02}{months:02}{days:02}{hours:02}{minutes:02}{seconds:02}000R"
            ),
        }
    }
}

impl FromStr for SmppTime {
    type Err = SmppTimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn parse_1d(b: u8, field: &'static str) -> Result<u8, SmppTimeError> {
    if b.is_ascii_digit() {
        Ok(b - b'0')
    } else {
        Err(SmppTimeError::InvalidField {
            field,
            value: (b as char).to_string(),
        })
    }
}

fn parse_2d(bytes: &[u8], field: &'static str) -> Result<u8, SmppTimeError> {
    if bytes.len() == 2 && bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit() {
        Ok((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
    } else {
        Err(SmppTimeError::InvalidField {
            field,
            value: String::from_utf8_lossy(bytes).into_owned(),
        })
    }
}
