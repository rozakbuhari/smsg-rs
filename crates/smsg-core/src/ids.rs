use compact_str::CompactString;
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdError {
    #[error("invalid {kind} '{value}': must match {rule}")]
    Invalid {
        kind: &'static str,
        value: String,
        rule: &'static str,
    },
}

fn is_valid_id(s: &str, min: usize, max: usize) -> bool {
    let len = s.len();
    len >= min
        && len <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

macro_rules! define_id {
    ($name:ident, $kind:literal, $min:literal, $max:literal, $rule:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(CompactString);

        impl $name {
            pub fn new(value: impl Into<CompactString>) -> Result<Self, IdError> {
                let s: CompactString = value.into();
                if is_valid_id(s.as_str(), $min, $max) {
                    Ok(Self(s))
                } else {
                    Err(IdError::Invalid {
                        kind: $kind,
                        value: s.into_string(),
                        rule: $rule,
                    })
                }
            }

            /// Creates an ID without regex checks (for internal/test fixtures).
            pub fn new_unchecked(value: impl Into<CompactString>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0.as_str())
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;
            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

define_id!(Uid, "uid", 1, 16, "^[A-Za-z0-9_-]{1,16}$");
define_id!(Gid, "gid", 1, 16, "^[A-Za-z0-9_-]{1,16}$");
define_id!(Fid, "fid", 1, 16, "^[A-Za-z0-9_-]{1,16}$");
define_id!(Cid, "cid", 3, 25, "^[A-Za-z0-9_-]{3,25}$");

pub fn validate_username(s: &str) -> Result<CompactString, IdError> {
    if is_valid_id(s, 1, 15) {
        Ok(CompactString::new(s))
    } else {
        Err(IdError::Invalid {
            kind: "username",
            value: s.to_owned(),
            rule: "^[A-Za-z0-9_-]{1,15}$",
        })
    }
}
