//! Policy for the provider endpoints that the library fetches or posts to.

use url::Url;

/// Whether a client may talk to provider endpoints that are not https.
///
/// Provider endpoints carry credentials: the token endpoint carries the client
/// secret (or the user credentials in the password grant), the userinfo and
/// UMA2 endpoints carry bearer tokens, and the discovery document and the JWK
/// set decide which keys are trusted to sign id tokens. All of them must use
/// https, so [EndpointSecurity::RequireHttps] is the default.
///
/// [EndpointSecurity::AllowInsecure] is the explicit opt-out for development
/// providers, e.g. Keycloak at `http://localhost:8080`. It is reachable only
/// through the `*_insecure` methods and
/// [Client::allow_insecure_endpoints](crate::Client::allow_insecure_endpoints).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EndpointSecurity {
    /// Provider endpoints must use https.
    #[default]
    RequireHttps,
    /// Non-https provider endpoints are allowed.
    AllowInsecure,
}

/// Whether discovered provider endpoints must share the issuer's origin.
///
/// The issuer check of discovery makes the *document* trustworthy; this policy
/// optionally extends that trust to where the client actually sends
/// credentials. With [EndpointOrigin::AllowForeign] (what [Client::discover]
/// uses) the endpoints the document names are trusted on any host, which is
/// what the large providers need: Google serves its token endpoint on
/// `oauth2.googleapis.com` and Microsoft its userinfo endpoint on
/// `graph.microsoft.com`, with the issuer on another host. With
/// [EndpointOrigin::RequireIssuerOrigin] (what
/// `Client::discover_with_issuer_origin` uses) every endpoint the client sends
/// credentials to or takes its trust from must have the scheme, host and port
/// of the issuer, so a document that points the token endpoint or `jwks_uri`
/// at another host is refused instead of receiving the client secret or
/// becoming the signing trust root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EndpointOrigin {
    /// Discovered endpoints must have the issuer's origin.
    RequireIssuerOrigin,
    /// Discovered endpoints may be on any host.
    #[default]
    AllowForeign,
}

impl EndpointOrigin {
    /// Returns `Ok` if this policy allows the endpoint, the endpoint
    /// otherwise, for the caller to report.
    pub(crate) fn check<'e>(self, issuer: &Url, endpoint: &'e Url) -> Result<(), &'e Url> {
        match self {
            EndpointOrigin::RequireIssuerOrigin if endpoint.origin() != issuer.origin() => {
                Err(endpoint)
            }
            _ => Ok(()),
        }
    }
}

impl EndpointSecurity {
    /// Returns the url if this policy allows it, the url as an error otherwise.
    ///
    /// The caller decides which error type to report, since provider endpoints
    /// are reached both from the [Error](crate::error::Error) and from the
    /// [ClientError](crate::error::ClientError) api.
    pub(crate) fn check(self, url: &Url) -> Result<&Url, Url> {
        match self {
            EndpointSecurity::RequireHttps if url.scheme() != "https" => Err(url.clone()),
            _ => Ok(url),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("valid url")
    }

    #[test]
    fn require_https_rejects_non_https_urls() {
        let security = EndpointSecurity::RequireHttps;
        for rejected in [
            "http://example.com/realms/test",
            "http://localhost:8080/auth/realms/test",
            // A scheme that merely starts with https is not https.
            "https+unix://example.com/run/openid.sock",
        ] {
            let rejected = url(rejected);
            assert_eq!(security.check(&rejected), Err(rejected.clone()));
        }
    }

    #[test]
    fn require_https_accepts_https_urls() {
        let security = EndpointSecurity::RequireHttps;
        for accepted in [
            "https://example.com/realms/test",
            "https://localhost:8443/realms/test",
        ] {
            let accepted = url(accepted);
            assert_eq!(security.check(&accepted), Ok(&accepted));
        }
    }

    #[test]
    fn allow_insecure_accepts_any_url() {
        let security = EndpointSecurity::AllowInsecure;
        for accepted in [
            "http://localhost:8080/auth/realms/test",
            "https://example.com/realms/test",
        ] {
            let accepted = url(accepted);
            assert_eq!(security.check(&accepted), Ok(&accepted));
        }
    }

    #[test]
    fn default_is_https_only() {
        assert_eq!(EndpointSecurity::default(), EndpointSecurity::RequireHttps);
    }
}
