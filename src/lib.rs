#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by the Shared Access Signature every
//! `servicebus.windows.net` namespace takes: what a request carries to
//! prove who sent it, both sides.
//!
//! A token names the resource it is good for, when it stops being good and
//! which policy's key made it —
//! `SharedAccessSignature sr=<resource>&sig=<signature>&se=<expiry>&skn=<policy>`
//! — and the signature is HMAC-SHA256 under the key of the resource,
//! percent-encoded, a line feed, and the expiry in seconds since the epoch;
//! base64, then percent-encoded in its turn. The key is the policy's key as
//! the portal shows it, taken as the bytes of that text. Service Bus and
//! Event Hubs sign this way at the same namespaces. Both sides are here: a
//! Party's policy key presented as a token on what a Location sends
//! ([`SasPresenter`]), and a far end's token read into a claim
//! ([`SasInward`]) that the gates check against the keys they hold
//! ([`SasAuthenticator`]), with the HMAC's own constant-time check at the
//! end.
//!
//! ```text
//! lib.rs      the token, written and read, and its HMAC: what both sides
//!             compute
//! present.rs  outward: a token made (identity::authenticate::present)
//! admit.rs    inward: a far end's token, its claim for the gates
//!             (identity::authenticate::admit), and the gate that checks the claim
//! ```
//!
//! **What a transport keeps.** A request reaches the presenter, and a far
//! end's request this module, as one challenge (`net::http::signing`): the
//! scope's line, the resource the token is for —
//! `https://ns.servicebus.windows.net/orders` — then the head as it
//! travels. The identity's value is the policy, and its secret the
//! policy's key. A token a Location sends is good for [`LIFETIME`], five
//! minutes from the moment it is made, long enough for a request and short
//! enough that a token read in transit is soon worth nothing.
//!
//! The mechanism's computation in its own module (the owner, 2026-12-04:
//! *Each authentication should be in its module aka repo*), declared here
//! ([`mechanism`]). azure-service-bus carried it until 2026-09-14, the http
//! technology until 2026-09-22 and the azure transport until 2026-12-04.
//!
//! **The body is not signed**, nor the request: a token is good for every
//! request at its resource until it expires. TLS is what keeps a token and
//! the message it carries from being read on the way.

pub mod admit;
pub mod present;

pub use admit::{SasAuthenticator, SasInward};
pub use present::SasPresenter;

use std::fmt::NumBuffer;

use codec::base64;
use codec::digest::HmacSha256;
use codec::percent::{decode_pairs, encode};
use identity::authenticate::AuthenticateError;
use net::Target;
use xcore::{Assurance, Clock, IdentityClass, Layer, Mechanism, SystemClock};

/// The scheme a token's `Authorization` opens with.
pub const SCHEME: &str = "SharedAccessSignature";

/// How long a token a Location makes stays good, in seconds: five minutes.
pub const LIFETIME: u64 = 300;

/// The mechanism, declared by this module, which implements it: a shared
/// access policy's key both sides hold, proved by whoever sends the token.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "azure-sas",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// The `Authorization` value `policy`'s `key` makes for `resource`, good
/// until `expiry`, seconds since the epoch.
#[must_use]
pub fn token(policy: &str, key: &[u8], resource: &str, expiry: u64) -> String {
    let resource = encode(resource, false);
    let signature = base64::encode(&mac(key, &resource, expiry).finish());
    format!(
        "{SCHEME} sr={resource}&sig={}&se={expiry}&skn={policy}",
        encode(&signature, false)
    )
}

/// The HMAC under `key` over the encoded resource and the expiry: finished
/// it is the signature, and its check compares one in constant time.
#[must_use]
pub fn mac(key: &[u8], encoded_resource: &str, expiry: u64) -> HmacSha256 {
    let mut mac = HmacSha256::new(key);
    mac.update(encoded_resource.as_bytes());
    mac.update(b"\n");
    mac.update(expiry.format_into(&mut NumBuffer::new()).as_bytes());
    mac
}

/// What a token said, read back by the far end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// The resource the token is good for, decoded:
    /// `https://ns.servicebus.windows.net/orders`.
    pub resource: String,
    /// When it stops being good, seconds since the epoch.
    pub expiry: u64,
    /// The policy whose key made it.
    pub policy: String,
    /// The signature, base64, decoded from the token's percent-encoding.
    pub signature: String,
}

impl Token {
    /// The scheme and authority of the resource, which is the namespace
    /// it lives in: `https://ns.servicebus.windows.net`; the resource
    /// whole where it is not a URL.
    #[must_use]
    pub fn namespace(&self) -> &str {
        Target::parse(&self.resource).map_or(&self.resource, |resource| resource.root())
    }

    /// The path the token covers under its namespace, opening with `/`.
    #[must_use]
    pub fn path(&self) -> &str {
        match self.resource.get(self.namespace().len()..) {
            Some("") => "/",
            Some(path) => path,
            // Never, as the namespace opens the resource; were it not, the
            // resource whole, which no request's path starts with.
            None => &self.resource,
        }
    }
}

/// What an `Authorization` value says, or why it is not a token.
///
/// # Errors
///
/// Where the value is not a `SharedAccessSignature` with its four parts,
/// with Service Bus's own subcode.
pub fn parse(authorization: &str) -> Result<Token, AuthenticateError> {
    let malformed = || AuthenticateError::new("40104: Malformed authorization token");
    let fields = authorization
        .strip_prefix(SCHEME)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or_else(malformed)?;
    let mut token = Token {
        resource: String::new(),
        expiry: 0,
        policy: String::new(),
        signature: String::new(),
    };
    for (name, value) in decode_pairs(fields) {
        match name.as_str() {
            "sr" => token.resource = value,
            "sig" => token.signature = value,
            "se" => {
                // Service Bus answers every malformed token with its one
                // subcode, so the expiry's own fault is not said.
                let Ok(expiry) = value.parse() else {
                    return Err(malformed());
                };
                token.expiry = expiry;
            }
            "skn" => token.policy = value,
            _ => return Err(malformed()),
        }
    }
    if token.resource.is_empty() || token.signature.is_empty() || token.policy.is_empty() {
        return Err(malformed());
    }
    Ok(token)
}

/// The moment now, in seconds since the epoch, which is how `se` counts:
/// the one clock's (`xcore::Clock`).
#[must_use]
pub fn now() -> u64 {
    u64::try_from(SystemClock.unix_seconds()).unwrap_or(0)
}

#[cfg(test)]
mod tests;
