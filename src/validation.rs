use biscuit::SingleOrMultiple;
use chrono::{DateTime, Duration, Utc};

use crate::{
    Claims, Config,
    error::{Error, Expiry, Mismatch, Missing, Validation},
};

/// Validate token issuer.
pub fn validate_token_issuer<C: Claims>(claims: &C, config: &Config) -> Result<(), Error> {
    if claims.iss() != &config.issuer {
        let expected = config.issuer.as_str().to_string();
        let actual = claims.iss().as_str().to_string();
        return Err(Validation::Mismatch(Mismatch::Issuer { expected, actual }).into());
    }

    Ok(())
}

/// Validate token nonce.
pub fn validate_token_nonce<'nonce, C: Claims>(
    claims: &C,
    nonce: impl Into<Option<&'nonce str>>,
) -> Result<(), Error> {
    if let Some(expected) = nonce.into() {
        match claims.nonce() {
            Some(actual) => {
                if expected != actual {
                    let expected = expected.to_string();
                    let actual = actual.to_string();
                    return Err(Validation::Mismatch(Mismatch::Nonce { expected, actual }).into());
                }
            }
            None => return Err(Validation::Missing(Missing::Nonce).into()),
        }
    }

    Ok(())
}

/// Validate token aud.
pub fn validate_token_aud<C: Claims>(claims: &C, client_id: &str) -> Result<(), Error> {
    if !claims.aud().contains(client_id) {
        return Err(Validation::Missing(Missing::Audience).into());
    }
    // By spec, if there are multiple auds, we must have an azp
    if let SingleOrMultiple::Multiple(aud) = claims.aud() {
        if aud.len() > 1 && claims.azp().is_none() {
            return Err(Validation::Missing(Missing::AuthorizedParty).into());
        }
    }
    // If there is an authorized party, it must be our client_id
    if let Some(actual) = claims.azp() {
        if actual != client_id {
            let expected = client_id.to_string();
            let actual = actual.to_string();
            return Err(
                Validation::Mismatch(Mismatch::AuthorizedParty { expected, actual }).into(),
            );
        }
    }

    Ok(())
}

/// Clock skew accepted for time claims that must lie in the past, as the
/// specification allows ("a few minutes, usually no more than").
pub const CLOCK_SKEW_LEEWAY: Duration = Duration::seconds(300);

/// Validate token expiration against current time.
///
/// # Errors
///
/// - [Validation::Expired] if the token is expired or, under a `max_age`, too
///   old or with an `auth_time` in the future
/// - [Validation::Missing] if a `max_age` is given and the token has no
///   `auth_time`
pub fn validate_token_exp<'max_age, C: Claims>(
    claims: &C,
    max_age: impl Into<Option<&'max_age Duration>>,
) -> Result<(), Error> {
    let now = Utc::now();
    let exp = claims.exp();
    if exp <= now.timestamp() {
        return Err(Validation::Expired(
            DateTime::from_timestamp(exp, 0)
                .map(Expiry::Expires)
                .unwrap_or_else(|| Expiry::NotUnix(exp)),
        )
        .into());
    }

    // A token issued in the future, beyond clock skew, is not a token this
    // clock can reason about; every later time check would be relative to it.
    reject_future(claims.iat(), now.timestamp())?;

    if let Some(max) = max_age.into() {
        match claims.auth_time() {
            Some(time) => {
                // `auth_time` in the future would make the age negative, and
                // so pass every `max_age`, including `max_age = 0`.
                reject_future(time, now.timestamp())?;
                let age = Duration::seconds(now.timestamp() - time);
                if age >= *max {
                    return Err(Validation::Expired(Expiry::MaxAge(age)).into());
                }
            }
            None => return Err(Validation::Missing(Missing::AuthTime).into()),
        }
    }

    Ok(())
}

/// Rejects a time claim that lies further in the future than the clock skew
/// leeway.
fn reject_future(time: i64, now: i64) -> Result<(), Error> {
    let ahead = Duration::seconds(time - now);
    if ahead > CLOCK_SKEW_LEEWAY {
        return Err(Validation::Expired(Expiry::NotYetValid(ahead)).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `Claims` value with every field set from a timestamp offset, so the
    /// time checks can be exercised at known positions relative to `now`.
    #[derive(Clone)]
    struct TestClaims {
        iat: i64,
        auth_time: Option<i64>,
        exp: i64,
    }

    impl TestClaims {
        fn at(iat_offset: i64, auth_time_offset: Option<i64>) -> Self {
            let now = Utc::now().timestamp();
            Self {
                iat: now + iat_offset,
                auth_time: auth_time_offset.map(|offset| now + offset),
                exp: now + 3600,
            }
        }
    }

    impl Claims for TestClaims {
        fn iss(&self) -> &url::Url {
            unimplemented!("not needed for time validation")
        }
        fn sub(&self) -> &str {
            unimplemented!("not needed for time validation")
        }
        fn aud(&self) -> &biscuit::SingleOrMultiple<String> {
            unimplemented!("not needed for time validation")
        }
        fn exp(&self) -> i64 {
            self.exp
        }
        fn iat(&self) -> i64 {
            self.iat
        }
        fn auth_time(&self) -> Option<i64> {
            self.auth_time
        }
        fn nonce(&self) -> Option<&String> {
            None
        }
        fn at_hash(&self) -> Option<&String> {
            None
        }
        fn c_hash(&self) -> Option<&String> {
            None
        }
        fn acr(&self) -> Option<&String> {
            None
        }
        fn amr(&self) -> Option<&Vec<String>> {
            None
        }
        fn azp(&self) -> Option<&String> {
            None
        }
        fn userinfo(&self) -> &crate::Userinfo {
            unimplemented!("not needed for time validation")
        }
    }

    #[test]
    fn future_auth_time_is_rejected_under_max_age() {
        let claims = TestClaims::at(0, Some(100_000));
        let err = validate_token_exp(&claims, Some(&Duration::seconds(1))).unwrap_err();
        assert!(matches!(
            err,
            Error::Validation(Validation::Expired(Expiry::NotYetValid(_)))
        ));
    }

    #[test]
    fn future_auth_time_within_clock_skew_is_accepted() {
        let claims = TestClaims::at(0, Some(60));
        assert!(validate_token_exp(&claims, Some(&Duration::seconds(1))).is_ok());
    }

    #[test]
    fn past_auth_time_passes_max_age_only_when_young_enough() {
        let claims = TestClaims::at(0, Some(-30));
        assert!(validate_token_exp(&claims, Some(&Duration::seconds(60))).is_ok());
        let err = validate_token_exp(&claims, Some(&Duration::seconds(10))).unwrap_err();
        assert!(matches!(
            err,
            Error::Validation(Validation::Expired(Expiry::MaxAge(_)))
        ));
    }

    #[test]
    fn future_iat_is_rejected_even_without_max_age() {
        let claims = TestClaims::at(100_000, None);
        let err = validate_token_exp(&claims, None::<&Duration>).unwrap_err();
        assert!(matches!(
            err,
            Error::Validation(Validation::Expired(Expiry::NotYetValid(_)))
        ));
    }

    #[test]
    fn future_iat_within_clock_skew_is_accepted() {
        let claims = TestClaims::at(60, None);
        assert!(validate_token_exp(&claims, None::<&Duration>).is_ok());
    }
}
