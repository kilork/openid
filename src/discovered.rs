use biscuit::{Empty, jwk::JWKSet};
use reqwest::{Client, StatusCode};
use url::Url;

use crate::{
    Config, Configurable, Provider,
    error::{Error, Mismatch, Validation},
    security::{EndpointOrigin, EndpointSecurity},
};

/// A discovered provider.
///
/// This struct is used to store configuration for a provider that was
/// discovered using the discovery protocol.
#[derive(Debug, Clone)]
pub struct Discovered {
    config: Config,
    credentials_in_body: bool,
}

impl Provider for Discovered {
    fn auth_uri(&self) -> &Url {
        &self.config.authorization_endpoint
    }

    fn token_uri(&self) -> &Url {
        &self.config.token_endpoint
    }

    fn credentials_in_body(&self) -> bool {
        self.credentials_in_body
    }
}

impl Configurable for Discovered {
    fn config(&self) -> &Config {
        &self.config
    }
}

impl From<Config> for Discovered {
    fn from(value: Config) -> Self {
        Self {
            config: value,
            credentials_in_body: false,
        }
    }
}

impl Discovered {
    /// Set the credentials in body flag for a discovered provider
    pub fn set_credentials_in_body(&mut self, in_body: bool) {
        self.credentials_in_body = in_body;
    }
}

/// Well-known path segments of the provider configuration document.
const WELL_KNOWN: [&str; 2] = [".well-known", "openid-configuration"];

/// Discovers provider configuration, validating the issuer of the discovered
/// configuration against the requested issuer.
///
/// For an issuer with a path component the metadata location of [RFC 8414
/// 3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3) is tried first and
/// the location of [OpenID Connect Discovery
/// 4.1](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest)
/// is used as fallback, as [RFC 8414
/// 5](https://www.rfc-editor.org/rfc/rfc8414.html#section-5) requests. The
/// fallback is taken when the first location answers with a 4xx status: the RFC
/// requires falling back when retrieval fails without mandating a status code,
/// and providers such as AWS Cognito answer 400. This costs one extra request
/// for providers that publish their document only in the OpenID Connect
/// location, e.g. Keycloak; issuers without a path component are not affected,
/// since both transformations produce the same url for them.
///
/// The issuer and the urls it returns are checked with `security`: a
/// development provider reached over plain http has to opt in with
/// [EndpointSecurity::AllowInsecure].
///
/// # Errors
///
/// - [Error::Insecure] if the issuer is not https and https is required
/// - [Error::CannotBeABase] if the issuer url cannot be used as a base url
/// - [Error::Http] if a request fails, or if neither metadata location can be
///   retrieved
/// - [Error::ClientError] if a response is too big or is not valid JSON
/// - [Error::Validation] if the discovered issuer mismatches the requested
///   issuer
/// - [Error::Validation] if a discovered endpoint is not on the issuer's origin
///   and `origin` requires it
pub async fn discover(
    client: &Client,
    issuer: Url,
    security: EndpointSecurity,
    origin: EndpointOrigin,
) -> Result<Config, Error> {
    security.check(&issuer).map_err(Error::Insecure)?;

    if has_path_component(&issuer) {
        let rfc8414 = rfc8414_url(&issuer, &WELL_KNOWN)?;
        match config_at(client, rfc8414, &issuer, security, origin).await {
            Ok(config) => return Ok(config),
            // Only an unavailable document makes the OpenID Connect location
            // worth trying; a mismatch or a broken response must not.
            Err(Error::Http(err)) if should_fallback_to_oidc(err.status()) => {}
            Err(err) => return Err(err),
        }
    }

    let well_known = well_known_url(&issuer, &WELL_KNOWN)?;
    config_at(client, well_known, &issuer, security, origin).await
}

/// Whether a failed fetch of the RFC 8414 metadata location should fall back to
/// the OpenID Connect Discovery location.
///
/// RFC 8414 5 requires falling back when retrieval fails without mandating
/// 404, so any 4xx status counts as the document not being available there.
/// Server errors and transport failures are not retried at another location.
fn should_fallback_to_oidc(status: Option<StatusCode>) -> bool {
    status.is_some_and(|status| status.is_client_error())
}

/// Fetches the provider configuration document from `url` and validates it
/// against the requested issuer.
async fn config_at(
    client: &Client,
    url: Url,
    issuer: &Url,
    security: EndpointSecurity,
    origin: EndpointOrigin,
) -> Result<Config, Error> {
    let resp = client.get(url).send().await?.error_for_status()?;
    let config: Config = crate::http::json(resp).await.map_err(Error::from)?;
    validate_discovered_issuer(issuer, &config.issuer, security)?;
    validate_endpoint_origins(issuer, credentialed_endpoints(&config), origin)?;
    Ok(config)
}

/// Whether the issuer has a path component, so that the two metadata
/// transformations produce different urls for it.
fn has_path_component(issuer: &Url) -> bool {
    !issuer.path().trim_matches('/').is_empty()
}

/// Builds the metadata url by inserting the well-known path between the host
/// and the path of the issuer, as specified by [RFC 8414
/// 3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3).
///
/// Any terminating `/` of the path is removed first, as required by [RFC 8414
/// 3.1](https://www.rfc-editor.org/rfc/rfc8414.html#section-3.1). For an issuer
/// without a path component this is the same url [well_known_url] builds.
///
/// # Errors
///
/// - [Error::CannotBeABase] if the url cannot be used as a base url
fn rfc8414_url(issuer: &Url, suffix: &[&str]) -> Result<Url, Error> {
    if issuer.cannot_be_a_base() {
        return Err(Error::CannotBeABase);
    }

    let path = issuer
        .path()
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_owned();

    let mut well_known = String::from("/");
    well_known.push_str(&suffix.join("/"));
    if !path.is_empty() {
        well_known.push('/');
        well_known.push_str(&path);
    }

    // [Url::set_path] keeps existing percent-encodings intact, so an issuer path
    // with escapes is carried over unchanged.
    let mut url = issuer.clone();
    url.set_path(&well_known);
    Ok(url)
}

/// Builds the well-known url of a provider document for an issuer.
///
/// Any terminating `/` is removed before the well-known path is appended, as
/// required by [OpenID Connect Discovery
/// 4.1](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest)
/// and [RFC 8414
/// 3.1](https://www.rfc-editor.org/rfc/rfc8414.html#section-3.1): appending to a
/// path that has a trailing slash would otherwise produce a `//` in the url.
///
/// # Errors
///
/// - [Error::CannotBeABase] if the url cannot be used as a base url
pub(crate) fn well_known_url(issuer: &Url, suffix: &[&str]) -> Result<Url, Error> {
    let mut url = issuer.clone();
    url.path_segments_mut()
        .map_err(|_| Error::CannotBeABase)?
        .pop_if_empty()
        .extend(suffix);
    Ok(url)
}

/// Validates that the issuer of the discovered provider configuration matches
/// the requested issuer, as required by [OpenID Connect Discovery
/// 3.1.2.2](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation).
///
/// The comparison is exact. Non-compliant providers that return a different
/// or templated issuer, like the Microsoft multi-tenant `{tenantid}` issuer,
/// are handled by their provider feature instead.
///
/// # Errors
///
/// - [Error::Validation] if the discovered issuer mismatches the requested
///   issuer
/// - [Error::Validation] with
///   [Mismatch::InvalidIssuer](crate::error::Mismatch::InvalidIssuer) if the
///   issuer has a query or a fragment, or is not https and `security` requires
///   https
pub fn validate_discovered_issuer(
    requested: &Url,
    discovered: &Url,
    security: EndpointSecurity,
) -> Result<(), Error> {
    if let Err(reason) = issuer_is_valid(discovered, security) {
        return Err(Validation::Mismatch(Mismatch::InvalidIssuer {
            issuer: discovered.to_string(),
            reason: reason.to_string(),
        })
        .into());
    }
    if requested == discovered {
        Ok(())
    } else {
        Err(Validation::Mismatch(Mismatch::Issuer {
            expected: requested.to_string(),
            actual: discovered.to_string(),
        })
        .into())
    }
}

/// An issuer identifier is "a URL using the `https` scheme with no query or
/// fragment components" (OpenID Connect Discovery 1.0, section 2); the https
/// requirement is relaxed by `EndpointSecurity::AllowInsecure`, for
/// development providers.
fn issuer_is_valid(issuer: &Url, security: EndpointSecurity) -> Result<(), &'static str> {
    if issuer.query().is_some() {
        return Err("an issuer must not have a query");
    }
    if issuer.fragment().is_some() {
        return Err("an issuer must not have a fragment");
    }
    if security.check(issuer).is_err() {
        return Err("an issuer must use https");
    }
    Ok(())
}

/// Validates that the endpoints the client sends credentials to or takes its
/// trust from are on the issuer's origin: authorization, token, userinfo,
/// introspection and JWK set.
///
/// The optional endpoints that carry no credentials or trust (`registration`,
/// `service_documentation`, `op_policy_uri`, `op_tos_uri`, `end_session`) are
/// not checked: the client either never requests them or only redirects the
/// user's browser to them, which the issuer's document may legitimately place
/// elsewhere.
///
/// # Errors
///
/// - [Error::Validation] with
///   [Mismatch::EndpointOrigin](crate::error::Mismatch::EndpointOrigin) for the
///   first endpoint on another origin
pub fn validate_discovered_endpoints(
    issuer: &Url,
    config: &Config,
    origin: EndpointOrigin,
) -> Result<(), Error> {
    validate_endpoint_origins(issuer, credentialed_endpoints(config), origin)
}

/// The endpoints of `config` the client sends credentials to or takes its
/// trust from.
fn credentialed_endpoints(config: &Config) -> impl Iterator<Item = &Url> {
    [
        Some(&config.authorization_endpoint),
        Some(&config.token_endpoint),
        Some(&config.jwks_uri),
        config.userinfo_endpoint.as_ref(),
        config.introspection_endpoint.as_ref(),
    ]
    .into_iter()
    .flatten()
}

/// Validates that every url in `endpoints` is on the issuer's origin, as
/// required by `origin`.
///
/// # Errors
///
/// - [Error::Validation] with
///   [Mismatch::EndpointOrigin](crate::error::Mismatch::EndpointOrigin) for the
///   first endpoint on another origin
pub fn validate_endpoint_origins<'e>(
    issuer: &Url,
    endpoints: impl IntoIterator<Item = &'e Url>,
    origin: EndpointOrigin,
) -> Result<(), Error> {
    for endpoint in endpoints {
        if origin.check(issuer, endpoint).is_err() {
            return Err(Validation::Mismatch(Mismatch::EndpointOrigin {
                expected: issuer.origin().unicode_serialization(),
                actual: endpoint.to_string(),
            })
            .into());
        }
    }
    Ok(())
}

/// Get the JWK set from the given Url.
///
/// # Errors
///
/// - [Error::Insecure] if the url isn't https; use [jwks_insecure] to allow
///   insecure urls, e.g. for a development provider like Keycloak at
///   `http://localhost:8080`
/// - reqwest errors
/// - JSON deserialization errors
///
/// This is a low-level helper, useful when working with providers that are not
/// fully OIDC compliant, e.g. when discovery documents are served from
/// non-standard locations and the [Client::discover](crate::Client::discover)
/// flow cannot be used.
///
/// The fetched keys are used for ID token signature verification, so only
/// point this at the `jwks_uri` of a provider you trust.
pub async fn jwks(client: &Client, url: Url) -> Result<JWKSet<Empty>, Error> {
    EndpointSecurity::RequireHttps
        .check(&url)
        .map_err(Error::Insecure)?;
    let resp = client.get(url).send().await?.error_for_status()?;
    resp.json().await.map_err(Error::from)
}

/// Get the JWK set from the given Url without https enforcement.
///
/// Same as [jwks], but allows non-https urls. The fetched keys are used for ID
/// token signature verification as well, so use it only with providers you
/// trust, e.g. a development Keycloak at `http://localhost:8080`.
///
/// # Errors
///
/// - reqwest errors
/// - JSON deserialization errors
pub async fn jwks_insecure(client: &Client, url: Url) -> Result<JWKSet<Empty>, Error> {
    let resp = client.get(url).send().await?.error_for_status()?;
    crate::http::json(resp).await.map_err(Error::from)
}

/// Get the JWK set from the given Url, enforcing the https scheme and a
/// custom response size limit.
///
/// Same as [jwks], but accepts a maximum response size, for providers whose
/// JWK set exceeds the default limit of 1 MiB (providers with many signing
/// keys). Use [jwks_insecure_with_max_size] to allow non-https urls.
///
/// A `max_response_size` of [usize::MAX] disables the limit.
///
/// # Errors
///
/// - [Error::Insecure] if the url isn't https
/// - [Error::ClientError](`ClientError::ResponseTooBig`) if the response
///   exceeds `max_response_size`
/// - reqwest errors
/// - JSON deserialization errors
pub async fn jwks_with_max_size(
    client: &Client,
    url: Url,
    max_response_size: usize,
) -> Result<JWKSet<Empty>, Error> {
    EndpointSecurity::RequireHttps
        .check(&url)
        .map_err(Error::Insecure)?;
    jwks_insecure_with_max_size(client, url, max_response_size).await
}

/// Get the JWK set from the given Url with a custom response size limit and
/// without https enforcement.
///
/// Same as [jwks_insecure], but accepts a maximum response size, for
/// providers whose JWK set exceeds the default limit of 1 MiB. The fetched
/// keys are used for ID token signature verification as well, so use it only
/// with providers you trust.
pub async fn jwks_insecure_with_max_size(
    client: &Client,
    url: Url,
    max_response_size: usize,
) -> Result<JWKSet<Empty>, Error> {
    let resp = client.get(url).send().await?.error_for_status()?;
    crate::http::json_with_limit(resp, max_response_size)
        .await
        .map_err(Error::from)
}

#[cfg(test)]
mod test {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("valid url")
    }

    #[test]
    fn well_known_url_appends_to_the_issuer_path() {
        let cases = [
            (
                "https://example.com",
                "https://example.com/.well-known/openid-configuration",
            ),
            (
                "https://example.com/",
                "https://example.com/.well-known/openid-configuration",
            ),
            (
                "https://example.com/oidc",
                "https://example.com/oidc/.well-known/openid-configuration",
            ),
            // A terminating slash must be removed, not doubled: see issue #105.
            (
                "https://example.com/oidc/",
                "https://example.com/oidc/.well-known/openid-configuration",
            ),
            (
                "http://localhost:8080/auth/realms/test/",
                "http://localhost:8080/auth/realms/test/.well-known/openid-configuration",
            ),
        ];

        for (issuer, expected) in cases {
            let actual = well_known_url(&url(issuer), &WELL_KNOWN).expect("well known url");
            assert_eq!(actual, url(expected), "issuer {issuer}");
        }
    }

    #[test]
    fn well_known_url_rejects_cannot_be_a_base_issuer() {
        let issuer = url("mailto:joe@example.com");
        let err = well_known_url(&issuer, &WELL_KNOWN).unwrap_err();
        assert!(
            matches!(err, Error::CannotBeABase),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rfc8414_url_inserts_the_well_known_path_before_the_issuer_path() {
        let cases = [
            // Without a path component both transformations coincide, which is
            // why that case needs no second request.
            (
                "https://example.com",
                "https://example.com/.well-known/openid-configuration",
            ),
            (
                "https://example.com/",
                "https://example.com/.well-known/openid-configuration",
            ),
            (
                "https://example.com/issuer1",
                "https://example.com/.well-known/openid-configuration/issuer1",
            ),
            // A terminating slash is removed, as required by RFC 8414 3.1.
            (
                "https://example.com/issuer1/",
                "https://example.com/.well-known/openid-configuration/issuer1",
            ),
            (
                "https://example.com/a/b/",
                "https://example.com/.well-known/openid-configuration/a/b",
            ),
            // Escapes in the issuer path are carried over, not re-encoded.
            (
                "https://example.com/a%20b/x",
                "https://example.com/.well-known/openid-configuration/a%20b/x",
            ),
            // An issuer must not have a query; if one is there it stays put
            // instead of ending up inside the well-known path.
            (
                "https://example.com/issuer1/?x=1",
                "https://example.com/.well-known/openid-configuration/issuer1?x=1",
            ),
        ];

        for (issuer, expected) in cases {
            let actual = rfc8414_url(&url(issuer), &WELL_KNOWN).expect("rfc 8414 url");
            assert_eq!(actual, url(expected), "issuer {issuer}");
        }
    }

    #[test]
    fn rfc8414_url_rejects_cannot_be_a_base_issuer() {
        let issuer = url("mailto:joe@example.com");
        let err = rfc8414_url(&issuer, &WELL_KNOWN).unwrap_err();
        assert!(
            matches!(err, Error::CannotBeABase),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn has_path_component_separates_root_issuers_from_pathed_ones() {
        for root in ["https://example.com", "https://example.com/"] {
            assert!(!has_path_component(&url(root)), "issuer {root}");
            // Both transformations have to agree for the single request to be
            // correct.
            assert_eq!(
                rfc8414_url(&url(root), &WELL_KNOWN).expect("rfc 8414 url"),
                well_known_url(&url(root), &WELL_KNOWN).expect("well known url"),
                "issuer {root}"
            );
        }

        for pathed in [
            "https://example.com/oidc",
            "https://example.com/oidc/",
            "https://example.com/a/b",
        ] {
            assert!(has_path_component(&url(pathed)), "issuer {pathed}");
        }
    }

    #[test]
    fn fallback_to_oidc_on_any_4xx_status() {
        assert!(should_fallback_to_oidc(Some(StatusCode::BAD_REQUEST)));
        assert!(should_fallback_to_oidc(Some(StatusCode::UNAUTHORIZED)));
        assert!(should_fallback_to_oidc(Some(StatusCode::FORBIDDEN)));
        assert!(should_fallback_to_oidc(Some(StatusCode::NOT_FOUND)));

        assert!(!should_fallback_to_oidc(Some(
            StatusCode::INTERNAL_SERVER_ERROR
        )));
        assert!(!should_fallback_to_oidc(Some(StatusCode::BAD_GATEWAY)));
        assert!(!should_fallback_to_oidc(None));
    }

    #[test]
    fn validate_discovered_issuer_pins_issuer() {
        let requested = url("https://example.com/common/v2.0");
        assert!(
            validate_discovered_issuer(&requested, &requested, EndpointSecurity::RequireHttps)
                .is_ok()
        );

        assert!(
            validate_discovered_issuer(
                &requested,
                &url("https://attacker.example/common/v2.0"),
                EndpointSecurity::RequireHttps
            )
            .is_err()
        );
        assert!(
            validate_discovered_issuer(
                &requested,
                &url("https://example.com/common/v2.0/extra"),
                EndpointSecurity::RequireHttps
            )
            .is_err()
        );
        assert!(
            validate_discovered_issuer(
                &requested,
                &url("https://example.com/other/v2.0"),
                EndpointSecurity::RequireHttps
            )
            .is_err()
        );
        // An http issuer is not a mismatch but an invalid issuer, whichever
        // host it names.
        let invalid = validate_discovered_issuer(
            &url("http://example.com/common/v2.0"),
            &url("http://example.com/common/v2.0"),
            EndpointSecurity::RequireHttps,
        )
        .unwrap_err();
        assert!(matches!(
            &invalid,
            Error::Validation(Validation::Mismatch(Mismatch::InvalidIssuer { reason, .. }))
                if reason.contains("https")
        ));
    }

    #[test]
    fn issuer_with_query_or_fragment_is_invalid() {
        let requested = url("https://example.com");
        for (issuer, forbidden) in [
            ("https://example.com/?client_id=1", "query"),
            ("https://example.com/#token", "fragment"),
        ] {
            // Even when it equals the requested issuer exactly.
            let err = validate_discovered_issuer(
                &url(issuer),
                &url(issuer),
                EndpointSecurity::RequireHttps,
            )
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::Validation(Validation::Mismatch(Mismatch::InvalidIssuer { issuer: found, reason }))
                        if found == issuer && reason.contains(forbidden)
                ),
                "unexpected error {err}"
            );
        }
    }

    #[test]
    fn issuer_may_be_http_only_when_insecure_is_allowed() {
        let issuer = url("http://localhost:8080/realms/test");
        assert!(
            validate_discovered_issuer(&issuer, &issuer, EndpointSecurity::AllowInsecure).is_ok()
        );
        assert!(
            validate_discovered_issuer(&issuer, &issuer, EndpointSecurity::RequireHttps).is_err()
        );
        // The query and fragment rules do not depend on the scheme.
        for issuer in ["http://localhost:8080/?x=1", "http://localhost:8080/#f"] {
            let issuer = url(issuer);
            assert!(
                validate_discovered_issuer(&issuer, &issuer, EndpointSecurity::AllowInsecure)
                    .is_err()
            );
        }
    }

    /// A discovery document with every endpoint on the issuer's origin and
    /// the optional endpoints absent.
    fn config_with_endpoints(endpoints: &[(&str, &str)]) -> Config {
        let mut value = serde_json::json!({
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/auth",
            "token_endpoint": "https://example.com/token",
            "jwks_uri": "https://example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        for (field, endpoint) in endpoints {
            value[field] = serde_json::Value::String((*endpoint).to_string());
        }
        serde_json::from_value(value).expect("valid config")
    }

    #[test]
    fn discovered_endpoints_on_the_issuer_origin_are_accepted() {
        let issuer = url("https://example.com");
        for origin in [
            EndpointOrigin::RequireIssuerOrigin,
            EndpointOrigin::AllowForeign,
        ] {
            assert!(
                validate_discovered_endpoints(
                    &issuer,
                    &config_with_endpoints(&[
                        ("userinfo_endpoint", "https://example.com/userinfo"),
                        ("introspection_endpoint", "https://example.com/introspect"),
                    ]),
                    origin
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn discovered_endpoint_on_another_origin_is_rejected() {
        let issuer = url("https://example.com");
        for (field, foreign) in [
            ("token_endpoint", "https://attacker.example/token"),
            ("jwks_uri", "https://attacker.example/jwks"),
            ("authorization_endpoint", "https://attacker.example/auth"),
            ("userinfo_endpoint", "https://attacker.example/userinfo"),
            (
                "introspection_endpoint",
                "https://attacker.example/introspect",
            ),
        ] {
            let err = validate_discovered_endpoints(
                &issuer,
                &config_with_endpoints(&[(field, foreign)]),
                EndpointOrigin::RequireIssuerOrigin,
            )
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    Error::Validation(Validation::Mismatch(Mismatch::EndpointOrigin { expected, actual }))
                        if expected == "https://example.com" && actual == foreign
                ),
                "{field}: unexpected error {err}"
            );
            // The same document is what the default discovery accepts.
            assert!(
                validate_discovered_endpoints(
                    &issuer,
                    &config_with_endpoints(&[(field, foreign)]),
                    EndpointOrigin::AllowForeign
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn endpoint_origin_compares_scheme_host_and_port_only() {
        let issuer = url("https://example.com/oauth2");
        // A different path on the same origin is the normal case.
        assert!(
            EndpointOrigin::RequireIssuerOrigin
                .check(&issuer, &url("https://example.com/other/token"))
                .is_ok()
        );
        // A different port or scheme is a different origin.
        assert!(
            EndpointOrigin::RequireIssuerOrigin
                .check(&issuer, &url("https://example.com:8443/token"))
                .is_err()
        );
        assert!(
            EndpointOrigin::RequireIssuerOrigin
                .check(&issuer, &url("http://example.com/token"))
                .is_err()
        );
        assert!(
            EndpointOrigin::AllowForeign
                .check(&issuer, &url("https://attacker.example/token"))
                .is_ok()
        );
    }
}
