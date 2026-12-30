//! The inward side: a far end's token read into a claim for the gates
//! (`identity::authenticate::admit`), and the gate that checks the claim against the
//! policy keys it holds.
//!
//! A far end hands the request in one step, as `net::http::signing` writes
//! it. This module reads the token, refuses one for another resource than
//! the request is for, and claims the policy it names, with the resource,
//! the expiry and the signature as its proof; the gate refuses an expired
//! token, signs the resource and the expiry with the key it holds for that
//! policy and compares in constant time. A refusal carries Service Bus's own
//! subcode, as a namespace answers one.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use codec::base64;
use codec::percent::encode;
use context::Verified;
use identity::authenticate::admit::{Claim, Claiming, Inward, Opening};
use identity::authenticate::{AuthenticateError, Authenticator};
use identity::identify::Presented;
use xcore::{Mechanism, Secret};

use crate::{SCHEME, mac, now, parse};

/// The proof the resource the token is good for rides under, decoded.
pub const RESOURCE: &str = "azure-sas.resource";

/// The proof the token's expiry rides under, seconds since the epoch.
pub const EXPIRY: &str = "azure-sas.expiry";

/// The proof the token's signature rides under, in base64.
pub const SIGNATURE: &str = "azure-sas.signature";

/// The Shared Access Signature's inward side: a token read into an
/// `azure-sas` claim.
#[derive(Clone, Copy, Debug, Default)]
pub struct SasInward;

impl Inward for SasInward {
    fn names(&self) -> &'static [&'static str] {
        &[SCHEME]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == SCHEME).then(|| {
            Box::new(Reading {
                named: opening.user.map(str::to_string),
            }) as Box<dyn Claiming>
        })
    }
}

/// One request's token, and the policy its protocol named before it, where
/// it named one.
struct Reading {
    named: Option<String>,
}

impl Claiming for Reading {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let signing = net::http::signing::read(response)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        let request = &signing.request;
        let token = parse(
            request
                .header_value(codec::header::AUTHORIZATION)
                .ok_or_else(|| AuthenticateError::new("40105: Missing authorization token"))?,
        )?;
        if !request.path.starts_with(token.path()) {
            return Err(AuthenticateError::new(
                "40103: Invalid authorization token signature — another resource",
            ));
        }
        if let Some(named) = self.named.as_deref().filter(|named| *named != token.policy) {
            return Err(AuthenticateError::new(format!(
                "the token is made by '{}' where its protocol named '{named}'",
                token.policy
            )));
        }
        Ok(Claim::Presented(
            Presented::passed(crate::mechanism(), token.policy)
                .with_proof(RESOURCE, token.resource)
                .with_proof(EXPIRY, token.expiry.to_string())
                .with_proof(SIGNATURE, token.signature),
        ))
    }
}

/// The gate: an `azure-sas` claim checked against the key held for its
/// policy, and its expiry against the clock.
#[derive(Clone)]
pub struct SasAuthenticator {
    keys: BTreeMap<String, Secret>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for SasAuthenticator {
    fn default() -> Self {
        Self {
            keys: BTreeMap::new(),
            clock: Arc::new(now),
        }
    }
}

impl SasAuthenticator {
    /// Holding no key yet, telling time by the one clock ([`now`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, holding `secret`, as the portal shows it, as the key of
    /// `policy`.
    #[must_use]
    pub fn holding(mut self, policy: impl Into<String>, secret: Secret) -> Self {
        self.keys.insert(policy.into(), secret);
        self
    }

    /// The same, telling time by `clock`, seconds since the epoch.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }
}

/// The policies alone: a key is never printed.
impl fmt::Debug for SasAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SasAuthenticator")
            .field(&self.keys.keys())
            .finish()
    }
}

impl Authenticator for SasAuthenticator {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let name = presented.mechanism.name();
        if name != self.mechanism().name() {
            return Err(AuthenticateError::new(format!(
                "'{name}' is not a claim the azure-sas verifier reads"
            )));
        }
        let proof = |which: &str| {
            presented.proof(which).ok_or_else(|| {
                AuthenticateError::new(format!(
                    "no '{which}' proof was presented with the policy '{}'",
                    presented.value
                ))
            })
        };
        let (resource, expiry, signature) = (proof(RESOURCE)?, proof(EXPIRY)?, proof(SIGNATURE)?);
        // Service Bus answers every malformed token with its one subcode.
        let Ok(expiry) = expiry.parse::<u64>() else {
            return Err(AuthenticateError::new(
                "40104: Malformed authorization token",
            ));
        };
        if expiry <= (self.clock)() {
            return Err(AuthenticateError::new("40102: Expired authorization token"));
        }
        let Some(key) = self.keys.get(&presented.value) else {
            return Ok(Verified::Refused);
        };
        let Ok(given) = base64::decode(signature) else {
            return Ok(Verified::Refused);
        };
        Ok(
            if mac(key.value(), &encode(resource, false), expiry).verify(&given) {
                Verified::Proven
            } else {
                Verified::Refused
            },
        )
    }
}
