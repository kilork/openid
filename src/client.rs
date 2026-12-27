use std::{borrow::Cow, fmt, marker::PhantomData};

use biscuit::{
    CompactJson, Empty,
    jwa::{self, SignatureAlgorithm},
    jwk::{AlgorithmParameters, JWKSet},
    jws::Compact,
};
use chrono::Duration;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use serde_json::Value;
use url::{Url, form_urlencoded::Serializer};

use crate::{
    Bearer, Claims, Config, Configurable, Discovered, IdToken, OAuth2Error, Options, Provider,
    StandardClaims, Token, TokenIntrospection, Userinfo,
    bearer::TemporalBearerGuard,
    discovered,
    error::{
        ClientError, Decode, Error, Introspection as ErrorIntrospection, Jose, Missing,
        Userinfo as ErrorUserinfo, Validation,
    },
    pkce::{Pkce, generate_s256_pkce},
    redact::Redacted,
    security::{EndpointOrigin, EndpointSecurity},
    standard_claims_subject::StandardClaimsSubject,
    validation::{
        validate_token_access_token, validate_token_aud, validate_token_exp, validate_token_issuer,
        validate_token_nonce,
    },
};

/// OpenID Connect 1.0 / OAuth 2.0 client.
///
/// Every provider endpoint this client fetches or posts to must use https, so
/// an id token cannot be obtained or verified over a connection that is not
/// protected by TLS. See [Client::allow_insecure_endpoints] for the explicit
/// opt-out for development providers, and [Client::discover_insecure] when the
/// provider is discovered, since discovery is a request of its own.
///
/// Neither the client secret nor the PKCE code verifier is printed by the
/// [Debug](std::fmt::Debug) implementation, so a client can be formatted into a
/// log without leaking a credential.
#[derive(Clone)]
pub struct Client<P = Discovered, C: CompactJson + Claims = StandardClaims> {
    /// OAuth provider.
    pub provider: P,

    /// Client ID.
    pub client_id: String,

    /// Client secret.
    pub client_secret: Option<String>,

    /// Redirect URI.
    pub redirect_uri: Option<String>,

    /// Reqwest client used to send HTTP requests.
    pub http_client: reqwest::Client,

    /// The set of JSON Web Keys for this client. They will be discovered via an
    /// OIDC discovery process.
    pub jwks: Option<JWKSet<Empty>>,

    /// PKCE parameters.
    pub pkce: Option<Pkce>,

    /// Whether provider endpoints must use https.
    pub(crate) endpoint_security: EndpointSecurity,

    marker: PhantomData<C>,
}

/// The client secret is redacted: see issue
/// [#104](https://github.com/kilork/openid/issues/104). The PKCE code verifier
/// is redacted by [Pkce] itself.
impl<P: fmt::Debug, C: CompactJson + Claims> fmt::Debug for Client<P, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("provider", &self.provider)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_deref().map(Redacted),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("http_client", &self.http_client)
            .field("jwks", &self.jwks)
            .field("pkce", &self.pkce)
            .field("endpoint_security", &self.endpoint_security)
            .field("marker", &self.marker)
            .finish()
    }
}

// Common pattern in the Client::decode function when dealing with mismatched
// keys
macro_rules! wrong_key {
    ($expected:expr, $actual:expr) => {
        Err(Jose::WrongKeyType {
            expected: format!("{:?}", $expected),
            actual: format!("{:?}", $actual),
        }
        .into())
    };
}

impl<C: CompactJson + Claims> Client<Discovered, C> {
    /// Constructs a client from an issuer url and client parameters via
    /// discovery
    ///
    /// The issuer, the discovered endpoints and the JWK set must use https.
    /// Use [Client::discover_insecure] for a development provider like Keycloak
    /// at `http://localhost:8080`.
    ///
    /// # Errors
    ///
    /// - [Error::Insecure] if the issuer, the discovered endpoints or the JWK
    ///   set url is not https
    /// - [Error::Http] if the discovery or JWK set request fails
    /// - [Error::ClientError] if a response is too big or is not valid JSON
    /// - [Error::Validation] if the discovered issuer mismatches the requested
    ///   issuer
    ///
    /// The endpoints the document names are trusted on whatever host they
    /// name; to require them to be on the issuer's origin use
    /// [Client::discover_with_issuer_origin].
    pub async fn discover(
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
    ) -> Result<Self, Error> {
        Self::discover_with_client(reqwest::Client::new(), id, secret, redirect, issuer).await
    }

    /// Same as [Client::discover], but allows provider endpoints that are not
    /// https.
    ///
    /// Every provider endpoint carries credentials, so this is meant only for
    /// development providers, e.g. Keycloak at `http://localhost:8080`. The
    /// returned client keeps allowing non-https endpoints for its lifetime; see
    /// [Client::allow_insecure_endpoints].
    ///
    /// # Errors
    ///
    /// Same as [Client::discover], except that a non-https issuer, endpoint or
    /// JWK set url is accepted.
    pub async fn discover_insecure(
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
    ) -> Result<Self, Error> {
        Self::discover_with_client_insecure(reqwest::Client::new(), id, secret, redirect, issuer)
            .await
    }

    /// Constructs a client from an issuer url and client parameters via
    /// discovery, using the given http client.
    ///
    /// See [Client::discover].
    ///
    /// # Errors
    ///
    /// Same as [Client::discover], but also requires the authorization, token,
    /// userinfo, introspection and JWK set endpoints to be on the issuer's
    /// origin.
    ///
    /// [Client::discover] trusts the endpoints the discovery document names on
    /// any host, as long as the document's issuer matches: that is what the
    /// large providers need, since Google serves its token endpoint on
    /// `oauth2.googleapis.com` and Microsoft its userinfo endpoint on
    /// `graph.microsoft.com`, with an issuer on another host. This method
    /// refuses such a document, so the client secret only ever goes to the
    /// issuer's own host and the JWK set that signs id tokens is only ever
    /// fetched from it. Use it when your provider keeps every endpoint on the
    /// issuer's origin, to pin the document's endpoints to it.
    ///
    /// # Errors
    ///
    /// - [Error::Validation] with
    ///   [Mismatch::EndpointOrigin](crate::error::Mismatch::EndpointOrigin) if
    ///   an endpoint is not on the issuer's origin
    /// - the errors of [Client::discover]
    pub async fn discover_with_issuer_origin(
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
    ) -> Result<Self, Error> {
        Self::discover_with_client_and_security(
            reqwest::Client::new(),
            id,
            secret,
            redirect,
            issuer,
            EndpointSecurity::RequireHttps,
            EndpointOrigin::RequireIssuerOrigin,
        )
        .await
    }

    /// Constructs a client from an issuer url and client parameters via
    /// discovery, using the given http client.
    ///
    /// See [Client::discover].
    ///
    /// # Errors
    ///
    /// Same as [Client::discover].
    pub async fn discover_with_client(
        http_client: reqwest::Client,
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
    ) -> Result<Self, Error> {
        Self::discover_with_client_and_security(
            http_client,
            id,
            secret,
            redirect,
            issuer,
            EndpointSecurity::RequireHttps,
            EndpointOrigin::AllowForeign,
        )
        .await
    }

    /// Same as [Client::discover_with_client], but allows provider endpoints
    /// that are not https.
    ///
    /// See [Client::discover_insecure].
    ///
    /// # Errors
    ///
    /// Same as [Client::discover].
    pub async fn discover_with_client_insecure(
        http_client: reqwest::Client,
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
    ) -> Result<Self, Error> {
        Self::discover_with_client_and_security(
            http_client,
            id,
            secret,
            redirect,
            issuer,
            EndpointSecurity::AllowInsecure,
            EndpointOrigin::AllowForeign,
        )
        .await
    }

    async fn discover_with_client_and_security(
        http_client: reqwest::Client,
        id: String,
        secret: impl Into<Option<String>>,
        redirect: impl Into<Option<String>>,
        issuer: Url,
        security: EndpointSecurity,
        origin: EndpointOrigin,
    ) -> Result<Self, Error> {
        let config = discovered::discover(&http_client, issuer, security, origin).await?;
        let jwks = match security {
            EndpointSecurity::RequireHttps => {
                discovered::jwks(&http_client, config.jwks_uri.clone()).await?
            }
            EndpointSecurity::AllowInsecure => {
                discovered::jwks_insecure(&http_client, config.jwks_uri.clone()).await?
            }
        };

        let provider = config.into();

        let mut client = Self::new(provider, id, secret, redirect, http_client, Some(jwks));
        client.endpoint_security = security;

        Ok(client)
    }
}

impl<C: CompactJson + Claims, P: Provider + Configurable> Client<P, C> {
    /// Passthrough to the redirect_url stored in inth_oauth2 as a str.
    pub fn redirect_url(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    /// A reference to the config document of the provider obtained via
    /// discovery
    pub fn config(&self) -> &Config {
        self.provider.config()
    }

    /// Constructs the auth_url to redirect a client to the provider, for a
    /// client that serves a single login. Options are... optional. Use them
    /// as needed. Keep the Options struct around for authentication, or at
    /// least the `nonce` and `max_age` parameter - we need to verify they stay
    /// the same and validate if you used them.
    ///
    /// # Single login only
    ///
    /// The url carries the PKCE challenge of the verifier this client was
    /// created with, and the same verifier is sent again by
    /// [Client::request_token] and [Client::authenticate] to redeem every
    /// authorization code. RFC 7636 section 4.1 and RFC 9700 section 2.1.1
    /// make the verifier per-transaction: with one verifier for the lifetime
    /// of a shared client, every login it serves is redeemed by the same
    /// secret, so a verifier observed or leaked once compromises every login,
    /// past and future. Use [Client::auth_url_with_new_pkce] whenever one
    /// client serves more than one login.
    ///
    /// The authorization endpoint must use https, like every other provider
    /// endpoint: the url carries `client_id`, `state`, `nonce` and the PKCE
    /// challenge to the browser, and the authorization code and `state` come
    /// back the same way. A development provider on plain http has to opt in
    /// with [Client::allow_insecure_endpoints].
    ///
    /// # Errors
    ///
    /// - [Error::Insecure] if the authorization endpoint is not https and the
    ///   client allows only https endpoints
    pub fn auth_url(&self, options: &Options) -> Result<Url, Error> {
        self.auth_url_internal(options, self.pkce.as_ref())
    }

    /// Constructs the auth_url to redirect a client to the provider with a
    /// fresh PKCE verifier, which is returned with the url for the caller to
    /// keep until the authorization code arrives. Options are as for
    /// [Client::auth_url]. Note that calling this method ignores
    /// [Client::disable_pkce].
    ///
    /// Use this rather than [Client::auth_url] whenever one client serves more
    /// than one login: [Client::auth_url] reuses one verifier for every call,
    /// so the same secret redeems every authorization request, whereas here
    /// each login gets its own.
    ///
    /// The returned [Pkce] must be stored with the login it starts, keyed by
    /// the `state` or the session, and its verifier passed to
    /// [Client::request_token_pkce] to redeem that login's code;
    /// [Client::request_token] and [Client::authenticate] would send the
    /// client's own verifier instead and the provider would reject the code.
    ///
    /// # Errors
    ///
    /// - [Error::Insecure] if the authorization endpoint is not https and the
    ///   client allows only https endpoints
    pub fn auth_url_with_new_pkce(&self, options: &Options) -> Result<(Url, Pkce), Error> {
        let pkce = generate_s256_pkce();
        Ok((self.auth_url_internal(options, Some(&pkce))?, pkce))
    }

    /// Extracts the main logic of url creation which is called from different
    /// public methods
    fn auth_url_internal(&self, options: &Options, pkce: Option<&Pkce>) -> Result<Url, Error> {
        let scope = match options.scope.as_deref() {
            Some(scope) => {
                if !scope.contains("openid") {
                    Cow::Owned(String::from("openid ") + scope)
                } else {
                    Cow::Borrowed(scope)
                }
            }
            // Default scope value
            None => Cow::Borrowed("openid"),
        };

        let mut url = self.auth_uri_internal(&*scope, options.state.as_deref(), pkce)?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(ref nonce) = options.nonce {
                query.append_pair("nonce", nonce.as_str());
            }
            if let Some(ref display) = options.display {
                query.append_pair("display", display.as_str());
            }
            if let Some(ref prompt) = options.prompt {
                let s = prompt
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                query.append_pair("prompt", s.as_str());
            }
            if let Some(max_age) = options.max_age {
                query.append_pair("max_age", max_age.num_seconds().to_string().as_str());
            }
            if let Some(ref ui_locales) = options.ui_locales {
                query.append_pair("ui_locales", ui_locales.as_str());
            }
            if let Some(ref claims_locales) = options.claims_locales {
                query.append_pair("claims_locales", claims_locales.as_str());
            }
            if let Some(ref id_token_hint) = options.id_token_hint {
                query.append_pair("id_token_hint", id_token_hint.as_str());
            }
            if let Some(ref login_hint) = options.login_hint {
                query.append_pair("login_hint", login_hint.as_str());
            }
            if let Some(ref acr_values) = options.acr_values {
                query.append_pair("acr_values", acr_values.as_str());
            }
            if let Some(ref response_mode) = options.response_mode {
                query.append_pair("response_mode", response_mode.as_str());
            }
        }
        Ok(url)
    }

    /// Given an auth_code and auth options, request the token, decode, and
    /// validate it.
    ///
    /// The ID token is required: the `openid` scope is always requested, and
    /// the token endpoint must return an `id_token` for an authorization code
    /// in that flow. A response without one is an error, not a user that was
    /// not authenticated. Callers that only need the access token use
    /// [`Client::request_token`].
    ///
    /// # Errors
    ///
    /// - [Error::ClientError] if the token request fails
    /// - [Error::Validation] with
    ///   [Missing::IdToken](crate::error::Missing::IdToken) if the token
    ///   response has no `id_token`
    /// - the errors of [`Client::decode_token`] and
    ///   [`Client::validate_token_for_access_token`], which validates the
    ///   token's `at_hash` against the access token issued with it
    pub async fn authenticate(
        &self,
        auth_code: &str,
        nonce: impl Into<Option<&str>>,
        max_age: impl Into<Option<&Duration>>,
    ) -> Result<Token<C>, Error> {
        let bearer = self.request_token(auth_code).await.map_err(Error::from)?;
        let mut token: Token<C> = bearer.into();
        let Some(id_token) = token.id_token.as_mut() else {
            return Err(Validation::Missing(Missing::IdToken).into());
        };
        self.decode_token(id_token)?;
        self.validate_token_for_access_token(id_token, &token.bearer.access_token, nonce, max_age)?;
        Ok(token)
    }

    /// Mutates a Compact::encoded Token to Compact::decoded.
    ///
    /// # Errors
    ///
    /// - [Decode::MissingJwks] if no JWK set is configured for this client
    /// - [Decode::MissingKid] if the token has no key id and the key set has
    ///   more than one key
    /// - [Decode::MissingKey] if the key id on the token is not in the key set,
    ///   whatever the size of the key set
    /// - [Decode::DuplicateKey] if the key set publishes one key id twice
    /// - [Decode::EmptySet] if the keyset is empty
    /// - [Jose::WrongKeyType] if the alg of the key and the alg in the token
    ///   header mismatch
    /// - [Jose::WrongKeyType] if the specified key alg isn't a signature
    ///   algorithm
    /// - [Decode::UnsupportedOctetKeyPair] if the alg is octet key pair
    /// - [Decode::UnsupportedOctetKey] if the key set contains a symmetric
    ///   (`oct`) key, which a JWK Set must never publish
    /// - [Error::Jose] error if decoding fails
    pub fn decode_token<T: CompactJson>(&self, token: &mut IdToken<T>) -> Result<(), Error> {
        // This is an early return if the token is already decoded
        if let Compact::Decoded { .. } = *token {
            return Ok(());
        }

        let Some(jwks) = self.jwks.as_ref() else {
            return Err(Decode::MissingJwks.into());
        };

        let header = token.unverified_header()?;
        let key = select_key(jwks, header.registered.key_id.as_deref())?;

        if let Some(alg) = key.common.algorithm.as_ref() {
            if let jwa::Algorithm::Signature(sig) = *alg {
                if header.registered.algorithm != sig {
                    return wrong_key!(sig, header.registered.algorithm);
                }
            } else {
                return wrong_key!(SignatureAlgorithm::default(), alg);
            }
        }

        let alg = header.registered.algorithm;
        let secret = match key.algorithm {
            // A JWK Set is public: a symmetric key in it is no secret at all.
            AlgorithmParameters::OctetKey(_) => Err::<_, Error>(Decode::UnsupportedOctetKey.into()),
            AlgorithmParameters::RSA(ref params) => match alg {
                SignatureAlgorithm::RS256
                | SignatureAlgorithm::RS384
                | SignatureAlgorithm::RS512 => Ok(params.jws_public_key_secret()),
                _ => wrong_key!("RS256 | RS384 | RS512", alg),
            },
            AlgorithmParameters::EllipticCurve(ref params) => match alg {
                SignatureAlgorithm::ES256
                | SignatureAlgorithm::ES384
                | SignatureAlgorithm::ES512 => Ok(params.jws_public_key_secret()),
                _ => wrong_key!("ES256 | ES384 | ES512", alg),
            },
            AlgorithmParameters::OctetKeyPair(_) => Err(Decode::UnsupportedOctetKeyPair.into()),
        }?;

        *token = token.decode(&secret, alg)?;

        Ok(())
    }

    /// Validate a decoded token. If you don't get an error, its valid! Nonce
    /// and max_age come from your auth_uri options.
    ///
    /// # Errors
    ///
    /// - [Error::Jose] Error if the Token isn't decoded
    /// - [Error::Validation]::[Mismatch](crate::error::Validation::Mismatch)::[Issuer](crate::error::Mismatch::Issuer) if the provider issuer and token issuer mismatch
    /// - [Error::Validation]::[Mismatch](crate::error::Validation::Mismatch)::[Nonce](crate::error::Mismatch::Nonce) if a given nonce and the token nonce mismatch
    /// - [Error::Validation]::[Missing](crate::error::Validation::Missing)::[Nonce](crate::error::Missing::Nonce) if args has a nonce and the token does not
    /// - [Error::Validation]::[Missing](crate::error::Validation::Missing)::[Audience](crate::error::Missing::Audience) if the token aud doesn't contain the client id
    /// - [Error::Validation]::[Missing](crate::error::Validation::Missing)::[AuthorizedParty](crate::error::Missing::AuthorizedParty) if there are multiple audiences and azp is missing
    /// - [Error::Validation]::[Mismatch](crate::error::Validation::Mismatch)::[AuthorizedParty](crate::error::Mismatch::AuthorizedParty) if the azp is not the client_id
    /// - [Error::Validation]::[Expired](crate::error::Validation::Expired)::[Expires](crate::error::Expiry::Expires) if the current time is past the expiration time
    /// - [Error::Validation]::[Expired](crate::error::Validation::Expired)::[MaxAge](crate::error::Expiry::MaxAge) is the token is older than the provided max_age
    /// - [Error::Validation]::[Expired](crate::error::Validation::Expired)::[NotYetValid](crate::error::Expiry::NotYetValid) if `iat`, or `auth_time` under a `max_age`, lies in the future beyond the clock skew leeway
    /// - [Error::Validation]::[Missing](crate::error::Validation::Missing)::[AuthTime](crate::error::Missing::AuthTime) if a max_age was given and the token has no auth time
    pub fn validate_token<'nonce, 'max_age>(
        &self,
        token: &IdToken<C>,
        nonce: impl Into<Option<&'nonce str>>,
        max_age: impl Into<Option<&'max_age Duration>>,
    ) -> Result<(), Error> {
        let claims = token.payload()?;
        let config = self.config();

        validate_token_issuer(claims, config)?;

        validate_token_nonce(claims, nonce)?;

        validate_token_aud(claims, &self.client_id)?;

        validate_token_exp(claims, max_age)?;

        Ok(())
    }

    /// Validates a decoded token as [Client::validate_token] does, and
    /// additionally that it was issued together with `access_token`.
    ///
    /// OpenID Connect Core 1.0 section 3.1.3.6 requires the `at_hash` claim of
    /// the ID token to be validated against the access token whenever the
    /// token carries one; [Client::validate_token] cannot do so because it
    /// does not receive the access token. [Client::authenticate] uses this
    /// method. Use it when you validate a token yourself and have the access
    /// token it was issued with.
    ///
    /// # Errors
    ///
    /// - the errors of [Client::validate_token]
    /// - [Error::Validation] with
    ///   [Mismatch::AccessTokenHash](crate::error::Mismatch::AccessTokenHash)
    ///   if the token has an `at_hash` that does not match the access token
    /// - [Error::Validation] with
    ///   [Mismatch::AccessTokenHashUnsupported](crate::error::Mismatch::AccessTokenHashUnsupported)
    ///   if the token has an `at_hash` and is signed with an `alg` whose hash
    ///   is not SHA-256; such a token is refused, not accepted unchecked
    pub fn validate_token_for_access_token<'nonce, 'max_age>(
        &self,
        token: &IdToken<C>,
        access_token: &str,
        nonce: impl Into<Option<&'nonce str>>,
        max_age: impl Into<Option<&'max_age Duration>>,
    ) -> Result<(), Error> {
        self.validate_token(token, nonce, max_age)?;
        let algorithm = token.header()?.registered.algorithm;
        validate_token_access_token(token.payload()?, algorithm, access_token)
    }

    /// Get a userinfo json document for a given token at the provider's
    /// userinfo endpoint. Returns [Standard Claims](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims) as [Userinfo] struct.
    ///
    /// # Errors
    ///
    /// - [ErrorUserinfo::NoUrl] if this provider doesn't have a userinfo
    ///   endpoint
    /// - [Error::Insecure] if the userinfo url is not https
    /// - [Error::Jose] if the token is not decoded
    /// - [Error::Http] if something goes wrong getting the document
    /// - [Error::Json] if the response is not a valid Userinfo document
    /// - [ErrorUserinfo::MissingSubject] if subject (sub) is missing
    /// - [ErrorUserinfo::MismatchSubject] if the returned userinfo document and
    ///   tokens subject mismatch
    pub async fn request_userinfo(&self, token: &Token<C>) -> Result<Userinfo, Error> {
        self.request_userinfo_custom(token).await
    }

    /// Get a userinfo json document for a given token at the provider's
    /// userinfo endpoint. Returns [UserInfo Response](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)
    /// including non-standard claims. The sub (subject) Claim MUST always be
    /// returned in the UserInfo Response.
    ///
    /// # Errors
    ///
    /// - [ErrorUserinfo::NoUrl] if this provider doesn't have a userinfo
    ///   endpoint
    /// - [Error::Insecure] if the userinfo url is not https
    /// - [Decode::MissingKid] if the keyset has multiple keys but the key id on
    ///   the token is missing
    /// - [Decode::MissingKey] if the given key id is not in the key set
    /// - [Decode::EmptySet] if the keyset is empty
    /// - [Jose::WrongKeyType] if the alg of the key and the alg in the token
    ///   header mismatch
    /// - [Jose::WrongKeyType] if the specified key alg isn't a signature
    ///   algorithm
    /// - [Error::Jose] if the token is not decoded
    /// - [Error::Http] if something goes wrong getting the document
    /// - [Error::Json] if the response is not a valid Userinfo document
    /// - [ErrorUserinfo::MissingSubject] if subject (sub) is missing
    /// - [ErrorUserinfo::MismatchSubject] if the returned userinfo document and
    ///   tokens subject mismatch
    /// - [ErrorUserinfo::MissingContentType] if content-type header is missing
    /// - [ErrorUserinfo::ParseContentType] if content-type header is not
    ///   parsable
    /// - [ErrorUserinfo::WrongContentType] if content-type header is not
    ///   accepted
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use openid::{Bearer, DiscoveredClient, error::StandardClaimsSubjectMissing, StandardClaims, StandardClaimsSubject, Token};
    /// # use serde::{Deserialize, Serialize};
    /// # async fn _main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let bearer: Bearer = serde_json::from_str("{}").unwrap();
    /// # let token = Token::<StandardClaims>::from(bearer);
    /// # let client = DiscoveredClient::discover("client_id".to_string(), "client_secret".to_string(), "http://redirect".to_string(), url::Url::parse("http://issuer".into()).unwrap(),).await?;
    /// #[derive(Debug, Deserialize, Serialize)]
    /// struct CustomUserinfo(std::collections::HashMap<String, serde_json::Value>);
    ///
    /// impl StandardClaimsSubject for CustomUserinfo {
    ///    fn sub(&self) -> Result<&str, StandardClaimsSubjectMissing> {
    ///        self.0
    ///            .get("sub")
    ///            .and_then(|x| x.as_str())
    ///            .ok_or(StandardClaimsSubjectMissing)
    ///    }
    /// }
    ///
    /// impl openid::CompactJson for CustomUserinfo {}
    ///
    /// let custom_userinfo: CustomUserinfo = client.request_userinfo_custom(&token).await?;
    /// # Ok(()) }
    /// ```
    pub async fn request_userinfo_custom<U>(&self, token: &Token<C>) -> Result<U, Error>
    where
        U: StandardClaimsSubject,
    {
        let url = userinfo_endpoint(self.config(), self.endpoint_security)?;

        let auth_code = token.bearer.access_token.to_string();

        let response = self
            .http_client
            .get(url.clone())
            .bearer_auth(auth_code)
            .send()
            .await?
            .error_for_status()?;

        let content_type = response
            .headers()
            .get(&CONTENT_TYPE)
            .and_then(|content_type| content_type.to_str().ok())
            .ok_or(ErrorUserinfo::MissingContentType)?;

        let mime_type =
            match content_type {
                "application/json" => mime::APPLICATION_JSON,
                content_type => content_type.parse::<mime::Mime>().map_err(|_| {
                    ErrorUserinfo::ParseContentType {
                        content_type: content_type.to_string(),
                    }
                })?,
            };

        let info: U = match (mime_type.type_(), mime_type.subtype().as_str()) {
            (mime::APPLICATION, "json") => {
                let info_value: Value = crate::http::json(response).await.map_err(Error::from)?;
                if info_value.get("error").is_some() {
                    let oauth2_error: OAuth2Error = serde_json::from_value(info_value)?;
                    return Err(Error::ClientError(oauth2_error.into()));
                }
                serde_json::from_value(info_value)?
            }
            (mime::APPLICATION, "jwt") => {
                let jwt = response.text().await?;
                let mut jwt_encoded: Compact<U, Empty> = Compact::new_encoded(&jwt);
                self.decode_token(&mut jwt_encoded)?;
                let (_, info) = jwt_encoded.unwrap_decoded();
                info
            }
            _ => {
                return Err(ErrorUserinfo::WrongContentType {
                    content_type: content_type.to_string(),
                    body: response.bytes().await?.to_vec(),
                }
                .into());
            }
        };

        let claims = token.id_token.as_ref().map(|x| x.payload()).transpose()?;
        if let Some(claims) = claims {
            let info_sub = info.sub().map_err(ErrorUserinfo::from)?;
            if claims.sub() != info_sub {
                let expected = info_sub.to_string();
                let actual = claims.sub().to_string();
                return Err(ErrorUserinfo::MismatchSubject { expected, actual }.into());
            }
        }

        Ok(info)
    }

    /// Get a token introspection json document for a given token at the
    /// provider's token introspection endpoint. Returns [Token Introspection Response](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2)
    /// as [TokenIntrospection] struct.
    ///
    /// # Errors
    ///
    /// - [Error::Http] if something goes wrong getting the document
    /// - [Error::Insecure] if the token introspection url is not https
    /// - [Error::Json] if the response is not a valid TokenIntrospection
    ///   document
    /// - [ErrorIntrospection::MissingContentType] if content-type header is
    ///   missing
    /// - [ErrorIntrospection::NoUrl] if this provider doesn't have a token
    ///   introspection endpoint
    /// - [ErrorIntrospection::ParseContentType] if content-type header is not
    ///   parsable
    /// - [ErrorIntrospection::WrongContentType] if content-type header is not
    ///   accepted
    pub async fn request_token_introspection<I>(
        &self,
        token: &Token<C>,
    ) -> Result<TokenIntrospection<I>, Error>
    where
        I: CompactJson,
    {
        let url = introspection_endpoint(self.config(), self.endpoint_security)?;

        let access_token = token.bearer.access_token.to_string();

        let body = {
            let mut body = Serializer::new(String::new());
            body.append_pair("token", &access_token);
            body.finish()
        };

        let response = self
            .http_client
            .post(url.clone())
            .basic_auth(&self.client_id, self.client_secret.as_ref())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?
            .error_for_status()?;

        let content_type = response
            .headers()
            .get(&CONTENT_TYPE)
            .and_then(|content_type| content_type.to_str().ok())
            .ok_or(ErrorIntrospection::MissingContentType)?;

        let mime_type = match content_type {
            "application/json" => mime::APPLICATION_JSON,
            content_type => content_type.parse::<mime::Mime>().map_err(|_| {
                ErrorIntrospection::ParseContentType {
                    content_type: content_type.to_string(),
                }
            })?,
        };

        let info: TokenIntrospection<I> = match (mime_type.type_(), mime_type.subtype().as_str()) {
            (mime::APPLICATION, "json") => {
                let info_value: Value = crate::http::json(response).await.map_err(Error::from)?;
                if info_value.get("error").is_some() {
                    let oauth2_error: OAuth2Error = serde_json::from_value(info_value)?;
                    return Err(Error::ClientError(oauth2_error.into()));
                }
                serde_json::from_value(info_value)?
            }
            _ => {
                return Err(ErrorIntrospection::WrongContentType {
                    content_type: content_type.to_string(),
                    body: response.bytes().await?.to_vec(),
                }
                .into());
            }
        };

        Ok(info)
    }
}

impl<P, C> Client<P, C>
where
    P: Provider,
    C: CompactJson + Claims,
{
    /// Creates a client.
    ///
    /// # Examples
    ///
    /// ```
    /// use openid::{Client, StandardClaims};
    /// use openid::provider::google::Installed;
    ///
    /// let client: Client<_, StandardClaims> = Client::new(
    ///     Installed,
    ///     String::from("CLIENT_ID"),
    ///     String::from("CLIENT_SECRET"),
    ///     Some(String::from("urn:ietf:wg:oauth:2.0:oob")),
    ///     reqwest::Client::new(), None,
    /// );
    /// ```
    pub fn new(
        provider: P,
        client_id: String,
        client_secret: impl Into<Option<String>>,
        redirect_uri: impl Into<Option<String>>,
        http_client: reqwest::Client,
        jwks: Option<JWKSet<Empty>>,
    ) -> Self {
        Client {
            provider,
            client_id,
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            http_client,
            jwks,
            pkce: Some(generate_s256_pkce()),
            endpoint_security: EndpointSecurity::RequireHttps,
            marker: PhantomData,
        }
    }

    /// Returns an authorization endpoint URI to direct the user to.
    ///
    /// This function is used by [Client::auth_url].
    /// In most situations it is non needed to use it directly.
    ///
    /// See [RFC 6749, section 3.1](http://tools.ietf.org/html/rfc6749#section-3.1).
    ///
    /// # Errors
    ///
    /// - [Error::Insecure] if the authorization endpoint is not https and the
    ///   client allows only https endpoints
    ///
    /// # Examples
    ///
    /// ```
    /// use openid::Client;
    /// use openid::provider::google::Installed;
    ///
    /// let client: Client<_> = Client::new(
    ///     Installed,
    ///     String::from("CLIENT_ID"),
    ///     String::from("CLIENT_SECRET"),
    ///     Some(String::from("urn:ietf:wg:oauth:2.0:oob")),
    ///     reqwest::Client::new(), None,
    /// );
    ///
    /// let auth_uri = client.auth_uri(
    ///     Some("https://www.googleapis.com/auth/userinfo.email"),
    ///     None,
    /// )?;
    /// # Ok::<(), openid::error::Error>(())
    /// ```
    pub fn auth_uri<'scope, 'state>(
        &self,
        scope: impl Into<Option<&'scope str>>,
        state: impl Into<Option<&'state str>>,
    ) -> Result<Url, Error> {
        self.auth_uri_internal(scope, state, self.pkce.as_ref())
    }

    /// Extracts the core logic of creating the authorization endpoint URI. This
    /// is called from different public methods
    fn auth_uri_internal<'scope, 'state>(
        &self,
        scope: impl Into<Option<&'scope str>>,
        state: impl Into<Option<&'state str>>,
        pkce: Option<&Pkce>,
    ) -> Result<Url, Error> {
        let mut uri = self
            .endpoint_security
            .check(self.provider.auth_uri())
            .map_err(Error::Insecure)?
            .clone();

        {
            let mut query = uri.query_pairs_mut();

            query.append_pair("response_type", "code");
            query.append_pair("client_id", &self.client_id);

            if let Some(ref redirect_uri) = self.redirect_uri {
                query.append_pair("redirect_uri", redirect_uri);
            }

            if let Some(pkce) = pkce {
                query.append_pair("code_challenge", pkce.code_challenge());
                query.append_pair("code_challenge_method", pkce.code_challenge_method());
            }

            self.append_scope(&mut query, scope);

            if let Some(state) = state.into() {
                query.append_pair("state", state);
            }
        }

        Ok(uri)
    }

    /// Requests an access token using an authorization code with code verifier
    /// from PKCE configuration.
    ///
    /// See [RFC 6749, section 4.1.3](http://tools.ietf.org/html/rfc6749#section-4.1.3).
    /// See [RFC 7636, section 4.5](https://tools.ietf.org/html/rfc7636#section-4.5).
    pub async fn request_token(&self, code: &str) -> Result<Bearer, ClientError> {
        self.request_token_pkce(code, self.pkce.as_ref().map(|pkce| pkce.code_verifier()))
            .await
    }

    /// Requests an access token using an authorization code with code verifier.
    ///
    /// See [RFC 6749, section 4.1.3](http://tools.ietf.org/html/rfc6749#section-4.1.3).
    /// See [RFC 7636, section 4.5](https://tools.ietf.org/html/rfc7636#section-4.5).
    pub async fn request_token_pkce(
        &self,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Result<Bearer, ClientError> {
        // Ensure the non thread-safe `Serializer` is not kept across
        // an `await` boundary by localizing it to this inner scope.
        let body = {
            let mut body = Serializer::new(String::new());
            body.append_pair("grant_type", "authorization_code");
            body.append_pair("code", code);

            if let Some(code_verifier) = code_verifier {
                body.append_pair("code_verifier", code_verifier);
            }

            if let Some(ref redirect_uri) = self.redirect_uri {
                body.append_pair("redirect_uri", redirect_uri);
            }

            self.append_credentials(&mut body);

            body.finish()
        };

        let json = self.post_token(body).await?;
        let token: Bearer = serde_json::from_value(json)?;
        Ok(token)
    }

    /// Requests an access token using the Resource Owner Password Credentials
    /// Grant flow
    ///
    /// See [RFC 6749, section 4.3](https://tools.ietf.org/html/rfc6749#section-4.3)
    pub async fn request_token_using_password_credentials(
        &self,
        username: &str,
        password: &str,
        scope: impl Into<Option<&str>>,
    ) -> Result<Bearer, ClientError> {
        // Ensure the non thread-safe `Serializer` is not kept across
        // an `await` boundary by localizing it to this inner scope.
        let body = {
            let mut body = Serializer::new(String::new());
            body.append_pair("grant_type", "password");
            body.append_pair("username", username);
            body.append_pair("password", password);

            self.append_scope(&mut body, scope);

            self.append_credentials(&mut body);

            body.finish()
        };

        let json = self.post_token(body).await?;
        let token: Bearer = serde_json::from_value(json)?;
        Ok(token)
    }

    /// Requests an access token using the Client Credentials Grant flow
    ///
    /// See [RFC 6749, section 4.4](https://tools.ietf.org/html/rfc6749#section-4.4)
    pub async fn request_token_using_client_credentials(
        &self,
        scope: impl Into<Option<&str>>,
    ) -> Result<Bearer, ClientError> {
        // Ensure the non thread-safe `Serializer` is not kept across
        // an `await` boundary by localizing it to this inner scope.
        let body = {
            let mut body = Serializer::new(String::new());
            body.append_pair("grant_type", "client_credentials");

            self.append_scope(&mut body, scope);

            self.append_credentials(&mut body);

            body.finish()
        };

        let json = self.post_token(body).await?;
        let token: Bearer = serde_json::from_value(json)?;
        Ok(token)
    }

    /// Refreshes an access token.
    ///
    /// Values omitted by the authorization server in the refresh response are
    /// carried over from the previous token: the `refresh_token` (see
    /// [RFC 6749, section 10.4](https://datatracker.ietf.org/doc/html/rfc6749#section-10.4))
    /// and the `id_token` (see [OpenID Connect Core 1.0, section 12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokens)).
    ///
    /// See [RFC 6749, section 6](http://tools.ietf.org/html/rfc6749#section-6).
    pub async fn refresh_token(
        &self,
        token: impl AsRef<Bearer>,
        scope: impl Into<Option<&str>>,
    ) -> Result<Bearer, ClientError> {
        // Ensure the non thread-safe `Serializer` is not kept across
        // an `await` boundary by localizing it to this inner scope.
        let Some(refresh_token) = token.as_ref().refresh_token.as_deref() else {
            return Err(ClientError::MissingRefreshToken);
        };

        let body = {
            let mut body = Serializer::new(String::new());
            body.append_pair("grant_type", "refresh_token");
            body.append_pair("refresh_token", refresh_token);

            self.append_scope(&mut body, scope);

            self.append_credentials(&mut body);

            body.finish()
        };

        let json = self.post_token(body).await?;
        let mut new_token: Bearer = serde_json::from_value(json)?;
        carry_over_missing(&mut new_token, token.as_ref());
        Ok(new_token)
    }

    /// Ensures an access token is valid by refreshing it if necessary.
    pub async fn ensure_token(
        &self,
        token_guard: TemporalBearerGuard,
    ) -> Result<TemporalBearerGuard, ClientError> {
        if token_guard.expired() {
            self.refresh_token(token_guard, None).await.map(From::from)
        } else {
            Ok(token_guard)
        }
    }

    /// Disable PKCE of this [`Client<P, C>`].
    pub fn disable_pkce(&mut self) {
        self.pkce = None;
    }

    /// Replaces this client's PKCE verifier, so that the next
    /// [Client::auth_url] carries a new challenge. For a client that serves
    /// one login at a time and can be mutated between them; a client shared
    /// across logins needs [Client::auth_url_with_new_pkce] instead, which
    /// does not depend on the client being mutable.
    pub fn refresh_pkce(&mut self) {
        self.pkce = Some(generate_s256_pkce());
    }

    /// Allows this client to talk to provider endpoints that are not https.
    ///
    /// Provider endpoints carry credentials, so every one of them must use
    /// https: the token endpoint carries the client secret (or the user
    /// credentials in the password grant), the userinfo and introspection
    /// endpoints carry bearer tokens, and the JWK set decides which keys can
    /// sign id tokens. This is the explicit opt-out for development providers,
    /// e.g. Keycloak at `http://localhost:8080`.
    ///
    /// Prefer [Client::discover_insecure] when the provider is discovered,
    /// since discovery itself is a request that has to be allowed to use
    /// http before the client exists. See also
    /// [jwks_insecure](crate::jwks_insecure) for the standalone JWK set
    /// helper.
    pub fn allow_insecure_endpoints(&mut self) {
        self.endpoint_security = EndpointSecurity::AllowInsecure;
    }

    async fn post_token(&self, body: String) -> Result<Value, ClientError> {
        let token_uri = self
            .endpoint_security
            .check(self.provider.token_uri())
            .map_err(ClientError::Insecure)?;

        let response = self
            .http_client
            .post(token_uri.clone())
            .basic_auth(&self.client_id, self.client_secret.as_ref())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await?;

        let json: Value = crate::http::json(response).await?;

        let error: Result<OAuth2Error, _> = serde_json::from_value(json.clone());

        if let Ok(error) = error {
            Err(ClientError::from(error))
        } else {
            Ok(json)
        }
    }

    fn append_credentials(&self, body: &mut Serializer<String>) {
        if self.provider.credentials_in_body() {
            body.append_pair("client_id", &self.client_id);
            if let Some(client_secret) = self.client_secret.as_deref() {
                body.append_pair("client_secret", client_secret);
            }
        }
    }

    fn append_scope<'scope, T>(
        &self,
        body: &mut Serializer<T>,
        scope: impl Into<Option<&'scope str>>,
    ) where
        T: url::form_urlencoded::Target,
    {
        if let Some(scope) = scope.into() {
            body.append_pair("scope", scope);
        }
    }
}

/// Returns the userinfo endpoint of the provider, enforcing the endpoint
/// security policy.
///
/// # Errors
///
/// - [ErrorUserinfo::NoUrl] if the provider has no userinfo endpoint
/// - [Error::Insecure] if the url is not https and the client allows only https
///   endpoints
fn userinfo_endpoint(config: &Config, security: EndpointSecurity) -> Result<&Url, Error> {
    let url = config
        .userinfo_endpoint
        .as_ref()
        .ok_or(ErrorUserinfo::NoUrl)?;
    security.check(url).map_err(Error::Insecure)?;
    Ok(url)
}

/// Returns the token introspection endpoint of the provider, enforcing the
/// endpoint security policy.
///
/// # Errors
///
/// - [ErrorIntrospection::NoUrl] if the provider has no token introspection
///   endpoint
/// - [Error::Insecure] if the url is not https and the client allows only https
///   endpoints
fn introspection_endpoint(config: &Config, security: EndpointSecurity) -> Result<&Url, Error> {
    let url = config
        .introspection_endpoint
        .as_ref()
        .ok_or(ErrorIntrospection::NoUrl)?;
    security.check(url).map_err(Error::Insecure)?;
    Ok(url)
}

/// Selects the key a token must be verified against, following the `kid` in
/// the token header.
///
/// A `kid` on the token is authoritative whatever the size of the key set: a
/// token naming a key the set does not publish is refused with
/// [Decode::MissingKey] rather than silently verified against the one key that
/// happens to be there. That keeps the failure after a key rotation honest (a
/// stale token is reported as `MissingKey`, not as a signature error) and
/// makes the single-key case unable to accept a token minted under a key the
/// provider no longer publishes.
///
/// Only a token without a `kid` falls back to the single key, and only when
/// the set has exactly one: with several keys the `kid` is required.
///
/// # Errors
///
/// - [Decode::EmptySet] if the key set has no keys
/// - [Decode::DuplicateKey] if the key set publishes one `kid` twice
/// - [Decode::MissingKid] if the token has no `kid` and the set has several
///   keys
/// - [Decode::MissingKey] if the token's `kid` is not in the key set
fn select_key<'jwks, T>(
    jwks: &'jwks JWKSet<T>,
    kid: Option<&str>,
) -> Result<&'jwks biscuit::jwk::JWK<T>, Decode> {
    let first = jwks.keys.first().ok_or(Decode::EmptySet)?;

    let Some(kid) = kid else {
        return match jwks.keys.len() {
            1 => Ok(first),
            _ => Err(Decode::MissingKid),
        };
    };

    let mut matches = jwks
        .keys
        .iter()
        .filter(|key| key.common.key_id.as_deref() == Some(kid));
    let key = matches
        .next()
        .ok_or_else(|| Decode::MissingKey(kid.to_owned()))?;
    if matches.next().is_some() {
        return Err(Decode::DuplicateKey(kid.to_owned()));
    }
    Ok(key)
}

/// Carries over values the authorization server omitted from a refresh
/// response, so the refreshed token stays usable. See [`Client::refresh_token`]
/// for the specification references.
fn carry_over_missing(new_token: &mut Bearer, previous: &Bearer) {
    if new_token.refresh_token.is_none() {
        new_token.refresh_token = previous.refresh_token.clone();
    }
    if new_token.id_token.is_none() {
        new_token.id_token = previous.id_token.clone();
    }
}

#[cfg(test)]
mod tests {
    use biscuit::jwk::JWKSet;
    use url::Url;

    use super::{
        Client, carry_over_missing, introspection_endpoint, select_key, userinfo_endpoint,
    };
    use crate::{
        Bearer, Config, Empty, IdToken, StandardClaims,
        configurable::Configurable,
        error::{Decode, Error},
        options::Options,
        pkce::{Pkce, PkceSha256},
        provider::Provider,
        security::EndpointSecurity,
    };

    /// A minimal provider config, with the optional endpoints under test.
    fn config_with(userinfo: Option<&str>, introspection: Option<&str>) -> Config {
        let mut value = serde_json::json!({
            "issuer": "https://example.com",
            "authorization_endpoint": "https://example.com/authorize",
            "token_endpoint": "https://example.com/token",
            "jwks_uri": "https://example.com/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        });
        if let Some(userinfo) = userinfo {
            value["userinfo_endpoint"] = userinfo.into();
        }
        if let Some(introspection) = introspection {
            value["introspection_endpoint"] = introspection.into();
        }
        serde_json::from_value(value).expect("valid config")
    }

    #[test]
    fn endpoints_requiring_https_reject_http() {
        let config = config_with(
            Some("http://localhost:8080/userinfo"),
            Some("http://localhost:8080/introspect"),
        );

        let err = userinfo_endpoint(&config, EndpointSecurity::RequireHttps).unwrap_err();
        assert!(
            matches!(&err, Error::Insecure(url) if url.as_str() == "http://localhost:8080/userinfo"),
            "unexpected error: {err}"
        );

        let err = introspection_endpoint(&config, EndpointSecurity::RequireHttps).unwrap_err();
        assert!(
            matches!(&err, Error::Insecure(url) if url.as_str() == "http://localhost:8080/introspect"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn endpoints_accept_http_when_insecure_is_allowed() {
        let config = config_with(
            Some("http://localhost:8080/userinfo"),
            Some("http://localhost:8080/introspect"),
        );

        assert_eq!(
            userinfo_endpoint(&config, EndpointSecurity::AllowInsecure)
                .expect("userinfo endpoint")
                .as_str(),
            "http://localhost:8080/userinfo"
        );
        assert_eq!(
            introspection_endpoint(&config, EndpointSecurity::AllowInsecure)
                .expect("introspection endpoint")
                .as_str(),
            "http://localhost:8080/introspect"
        );
    }

    #[test]
    fn endpoints_accept_https() {
        let config = config_with(
            Some("https://example.com/userinfo"),
            Some("https://example.com/introspect"),
        );

        assert!(
            userinfo_endpoint(&config, EndpointSecurity::RequireHttps).is_ok(),
            "https userinfo endpoint must be accepted"
        );
        assert!(
            introspection_endpoint(&config, EndpointSecurity::RequireHttps).is_ok(),
            "https introspection endpoint must be accepted"
        );
    }

    #[test]
    fn missing_endpoints_are_reported_as_missing() {
        let config = config_with(None, None);

        let err = userinfo_endpoint(&config, EndpointSecurity::RequireHttps).unwrap_err();
        assert!(
            matches!(err, Error::Userinfo(crate::error::Userinfo::NoUrl)),
            "unexpected error: {err}"
        );

        let err = introspection_endpoint(&config, EndpointSecurity::RequireHttps).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Introspection(crate::error::Introspection::NoUrl)
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn client_requires_https_until_it_is_allowed() {
        let mut client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );

        assert_eq!(client.endpoint_security, EndpointSecurity::RequireHttps);
        client.allow_insecure_endpoints();
        assert_eq!(client.endpoint_security, EndpointSecurity::AllowInsecure);
    }

    #[test]
    fn debug_does_not_print_the_client_secret() {
        let client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            String::from("s3cr3t"),
            None::<String>,
            reqwest::Client::new(),
            None,
        );

        let rendered = format!("{client:?}");
        assert!(
            !rendered.contains("s3cr3t"),
            "the client secret leaked into the debug output: {rendered}"
        );
        // The field stays recognisable, so logs still tell whether a secret is
        // configured at all.
        assert!(rendered.contains("client_secret: Some(****)"), "{rendered}");
        assert!(rendered.contains("client_id: \"client_id\""), "{rendered}");
    }

    #[test]
    fn debug_shows_a_missing_client_secret_as_none() {
        let client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );

        let rendered = format!("{client:?}");
        assert!(rendered.contains("client_secret: None"), "{rendered}");
    }

    #[test]
    fn debug_does_not_print_the_pkce_code_verifier() {
        let mut client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );
        client.pkce = Some(Pkce::S256(PkceSha256 {
            code_verifier: String::from("the_verifier"),
            code_challenge: String::from("the_challenge"),
        }));

        let rendered = format!("{client:?}");
        assert!(
            !rendered.contains("the_verifier"),
            "the pkce code verifier leaked into the debug output: {rendered}"
        );
        // The challenge is sent in the authorization url, so printing it is
        // harmless and keeps the output useful.
        assert!(rendered.contains("the_challenge"), "{rendered}");
        assert!(rendered.contains("code_verifier: ****"), "{rendered}");
    }

    #[test]
    fn debug_of_a_plain_pkce_does_not_print_the_verifier() {
        let pkce = Pkce::Plain(String::from("the_plain_verifier"));
        let rendered = format!("{pkce:?}");
        assert!(
            !rendered.contains("the_plain_verifier"),
            "the plain pkce verifier leaked: {rendered}"
        );
        assert!(rendered.contains("Plain(****)"), "{rendered}");
    }

    #[derive(Debug)]
    struct Test {
        auth_uri: Url,
        token_uri: Url,
    }
    impl Provider for Test {
        fn auth_uri(&self) -> &Url {
            &self.auth_uri
        }
        fn token_uri(&self) -> &Url {
            &self.token_uri
        }
    }
    impl Test {
        fn new() -> Self {
            Self::with_auth_uri("https://example.com/oauth2/auth")
        }

        fn with_auth_uri(auth_uri: &str) -> Self {
            Test {
                auth_uri: Url::parse(auth_uri).unwrap(),
                token_uri: Url::parse("http://example.com/oauth2/token").unwrap(),
            }
        }
    }

    // This is required to meet the trait bound on the impl block where the auth_uri
    // and auth_url methods sit although this isn't called in those methods
    impl Configurable for Test {
        fn config(&self) -> &Config {
            unimplemented!("not needed for auth_url tests")
        }
    }

    /// A JWK Set is public, so a symmetric key published in it is no secret:
    /// a token signed with it must not verify (#130).
    #[test]
    fn decode_token_refuses_a_symmetric_key_in_the_jwks() {
        let jwks: JWKSet<Empty> = serde_json::from_str(
            r#"{"keys":[{"kty":"oct","kid":"s","k":"c2VjcmV0","alg":"HS256"}]}"#,
        )
        .expect("valid jwks");
        let client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            Some(jwks),
        );
        // Header `{"alg":"HS256","kid":"s"}`: the key-type refusal is reached
        // only once the token alg agrees with the key alg.
        let mut token: IdToken<StandardClaims> =
            crate::Jws::new_encoded("eyJhbGciOiJIUzI1NiIsImtpZCI6InMifQ.e30.");
        assert!(matches!(
            client.decode_token(&mut token).unwrap_err(),
            Error::Decode(Decode::UnsupportedOctetKey)
        ));
    }

    #[test]
    fn decode_token_without_jwks_is_an_error() {
        let client: Client<Test, StandardClaims> = Client::new(
            Test::new(),
            String::from("client_id"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );
        let mut token: IdToken<StandardClaims> = crate::Jws::new_encoded("e30.e30.");
        assert!(matches!(
            client.decode_token(&mut token).unwrap_err(),
            Error::Decode(Decode::MissingJwks)
        ));
    }

    fn test_pkce() -> Option<Pkce> {
        Some(Pkce::S256(PkceSha256 {
            code_verifier: String::from("code_verifier"),
            code_challenge: String::from("code_challenge"),
        }))
    }

    #[test]
    fn auth_uri() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        client.pkce = test_pkce();
        assert_eq!(
            "https://example.com/oauth2/auth?response_type=code&client_id=foo&code_challenge=code_challenge&code_challenge_method=S256",
            client.auth_uri(None, None).unwrap().as_str()
        );
    }

    #[test]
    fn auth_uri_with_redirect_uri() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            Some(String::from("http://example.com/oauth2/callback")),
            http_client,
            None,
        );
        client.pkce = test_pkce();
        assert_eq!(
            "https://example.com/oauth2/auth?response_type=code&client_id=foo&redirect_uri=http%3A%2F%2Fexample.com%2Foauth2%2Fcallback&code_challenge=code_challenge&code_challenge_method=S256",
            client.auth_uri(None, None).unwrap().as_str()
        );
    }

    #[test]
    fn auth_uri_with_scope() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        client.pkce = test_pkce();
        assert_eq!(
            "https://example.com/oauth2/auth?response_type=code&client_id=foo&code_challenge=code_challenge&code_challenge_method=S256&scope=baz",
            client.auth_uri(Some("baz"), None).unwrap().as_str()
        );
    }

    #[test]
    fn auth_uri_with_state() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        client.pkce = test_pkce();
        assert_eq!(
            "https://example.com/oauth2/auth?response_type=code&client_id=foo&code_challenge=code_challenge&code_challenge_method=S256&state=baz",
            client.auth_uri(None, Some("baz")).unwrap().as_str()
        );
    }

    #[test]
    fn auth_url_with_static_pkce() {
        let http_client = reqwest::Client::new();
        let client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        let url = client.auth_url(&Options::default()).unwrap();
        let url_str = url.as_str();
        assert!(
            url_str.starts_with("https://example.com/oauth2/auth?response_type=code&client_id=foo")
        );
        assert!(url_str.contains("code_challenge_method=S256"));
    }

    #[test]
    fn auth_url_with_disable_pkce() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        client.disable_pkce();
        let url = client.auth_url(&Options::default()).unwrap();
        let url_str = url.as_str();
        assert!(
            url_str.eq(
                "https://example.com/oauth2/auth?response_type=code&client_id=foo&scope=openid"
            )
        );
    }

    #[test]
    fn auth_url_with_new_pkce() {
        let http_client = reqwest::Client::new();
        let mut client: Client<_> = Client::new(
            Test::new(),
            String::from("foo"),
            String::from("bar"),
            None,
            http_client,
            None,
        );
        client.disable_pkce();
        let (url, pkce) = client.auth_url_with_new_pkce(&Options::default()).unwrap();
        let url_str = url.as_str();
        assert!(
            url_str.starts_with("https://example.com/oauth2/auth?response_type=code&client_id=foo")
        );
        assert!(url_str.contains(&format!("code_challenge={}", pkce.code_challenge())));
    }

    /// The authorization endpoint carries `state`, `nonce` and the PKCE
    /// challenge to the browser, so it must use https like every other
    /// provider endpoint (#126).
    #[test]
    fn auth_url_refuses_an_http_authorization_endpoint() {
        let client: Client<_> = Client::new(
            Test::with_auth_uri("http://example.com/oauth2/auth"),
            String::from("foo"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );
        let err = client.auth_url(&Options::default()).unwrap_err();
        assert!(
            matches!(&err, Error::Insecure(url) if url.as_str() == "http://example.com/oauth2/auth"),
            "unexpected error: {err}"
        );
        assert!(client.auth_uri(None, None).is_err());
        assert!(client.auth_url_with_new_pkce(&Options::default()).is_err());
    }

    #[test]
    fn auth_url_accepts_an_http_authorization_endpoint_when_insecure_is_allowed() {
        let mut client: Client<_> = Client::new(
            Test::with_auth_uri("http://example.com/oauth2/auth"),
            String::from("foo"),
            None::<String>,
            None::<String>,
            reqwest::Client::new(),
            None,
        );
        client.allow_insecure_endpoints();
        client.disable_pkce();
        assert_eq!(
            client.auth_url(&Options::default()).unwrap().as_str(),
            "http://example.com/oauth2/auth?response_type=code&client_id=foo&scope=openid"
        );
    }

    #[test]
    fn carries_over_missing_values() {
        let previous: Bearer = serde_json::from_str(
            r#"{"access_token":"old","token_type":"bearer","refresh_token":"r","id_token":"id"}"#,
        )
        .unwrap();

        // refresh response without refresh_token and id_token
        let mut refreshed: Bearer =
            serde_json::from_str(r#"{"access_token":"new","token_type":"bearer"}"#).unwrap();
        carry_over_missing(&mut refreshed, &previous);
        assert_eq!(refreshed.refresh_token.as_deref(), Some("r"));
        assert_eq!(refreshed.id_token.as_deref(), Some("id"));

        // values returned by the authorization server win
        let mut refreshed: Bearer = serde_json::from_str(
            r#"{"access_token":"new","token_type":"bearer","refresh_token":"r2","id_token":"id2"}"#,
        )
        .unwrap();
        carry_over_missing(&mut refreshed, &previous);
        assert_eq!(refreshed.refresh_token.as_deref(), Some("r2"));
        assert_eq!(refreshed.id_token.as_deref(), Some("id2"));
    }

    /// One key, token names a different `kid`: refused, not silently verified
    /// against the only key there (#128).
    #[test]
    fn select_key_refuses_a_kid_the_single_key_set_does_not_publish() {
        let jwks: JWKSet<Empty> =
            serde_json::from_str(r#"{"keys":[{"kty":"RSA","kid":"new","n":"AAAB","e":"AQAB"}]}"#)
                .unwrap();
        assert!(matches!(
            select_key(&jwks, Some("old")),
            Err(Decode::MissingKey(kid)) if kid == "old"
        ));
        assert!(select_key(&jwks, Some("new")).is_ok());
        // No `kid` on the token: the single key is the only candidate.
        assert!(select_key(&jwks, None).is_ok());
    }

    #[test]
    fn select_key_requires_a_kid_when_the_set_has_several_keys() {
        let jwks: JWKSet<Empty> =
            serde_json::from_str(r#"{"keys":[{"kty":"RSA","kid":"a","n":"AAAB","e":"AQAB"},{"kty":"RSA","kid":"b","n":"AAAB","e":"AQAB"}]}"#)
                .unwrap();
        assert!(matches!(select_key(&jwks, None), Err(Decode::MissingKid)));
        assert!(select_key(&jwks, Some("b")).is_ok());
        assert!(matches!(
            select_key(&jwks, Some("c")),
            Err(Decode::MissingKey(kid)) if kid == "c"
        ));
    }

    #[test]
    fn select_key_refuses_duplicate_key_ids() {
        let jwks: JWKSet<Empty> =
            serde_json::from_str(r#"{"keys":[{"kty":"RSA","kid":"a","n":"AAAB","e":"AQAB"},{"kty":"RSA","kid":"a","n":"AAAB","e":"AQAB"}]}"#)
                .unwrap();
        assert!(matches!(
            select_key(&jwks, Some("a")),
            Err(Decode::DuplicateKey(kid)) if kid == "a"
        ));
    }

    #[test]
    fn select_key_refuses_an_empty_set() {
        let jwks: JWKSet<Empty> = serde_json::from_str(r#"{"keys":[]}"#).unwrap();
        assert!(matches!(select_key(&jwks, None), Err(Decode::EmptySet)));
        assert!(matches!(
            select_key(&jwks, Some("a")),
            Err(Decode::EmptySet)
        ));
    }
}
