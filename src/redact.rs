//! Helpers that keep secrets out of `Debug` output.

use std::fmt;

/// Prints a secret as `****`.
///
/// Used by the `Debug` implementations of the types that hold credentials, so
/// that a client, a PKCE code verifier or a secret does not end up in logs when
/// something is formatted with `{:?}`.
pub(crate) struct Redacted<'a>(pub(crate) &'a str);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The value is deliberately not printed. It is destructured so that the
        // field is not reported as unread.
        let Redacted(_secret) = self;
        f.write_str("****")
    }
}

/// Prints a present JWT without its compact contents.
pub(crate) struct RedactedJwt;

impl fmt::Debug for RedactedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<jwt>")
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn redacted_never_prints_the_value() {
        for secret in ["s3cr3t", "hunter2", ""] {
            let rendered = format!("{:?}", Redacted(secret));
            assert_eq!(rendered, "****");
            if !secret.is_empty() {
                assert!(!rendered.contains(secret), "{rendered} leaks {secret}");
            }
        }
    }
}
