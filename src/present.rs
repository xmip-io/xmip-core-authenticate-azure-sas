//! The outward side: a token a Location sends, made with the shared access
//! policy key a Party holds (ADR-0019 clause 3, amendment 2026-12-04), in
//! this module, which checks a token inward.
//!
//! The identity's value is the policy — `RootManageSharedAccessKey`, say —
//! and its secret the policy's key, as the portal shows it. The challenge is
//! the request as `net::http::signing` writes it, its scope line the
//! resource the token is for; what is said is the `Authorization` value, a
//! token good for [`crate::LIFETIME`] from now. Whoever reads a token may use
//! it until then, so none is made for a clear channel.

use identity::authenticate::AuthenticateError;
use identity::authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step, kept_secret, unpresented,
};
use xcore::{Mechanism, Secret, SecretKind};

use crate::{LIFETIME, SCHEME, now, token};

/// HTTP's `Authorization: SharedAccessSignature`.
pub const AUTHORIZATION: Form = Form::new(Frame::Authorization, SCHEME);

/// A Party's `azure-sas` identity, its value the policy and its secret the
/// policy's key, making a token for each request it is handed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SasPresenter;

impl Presenter for SasPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[AUTHORIZATION]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != AUTHORIZATION {
            return Err(unpresented(&self.mechanism(), form));
        }
        kept_secret(
            &self.mechanism(),
            form,
            channel,
            "a token is good to whoever reads it until it expires",
        )?;
        identity.held(SecretKind::Password, "azure-sas")?;
        if identity.value.is_empty() {
            return Err(AuthenticateError::new(format!(
                "a Shared Access Signature names the policy whose key made it, and the secret \
                 '{}' is presented for none",
                identity.secret.name()
            )));
        }
        Ok(Box::new(Making {
            policy: identity.value.to_string(),
            key: Some(identity.secret.clone()),
        }))
    }
}

/// One request's token, its key dropped once it is made.
struct Making {
    policy: String,
    key: Option<Secret>,
}

impl Exchange for Making {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let Some(key) = self.key.take() else {
            return Ok(Step::Done);
        };
        let signing = net::http::signing::read(challenge)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        if signing.scope.is_empty() {
            return Err(AuthenticateError::new(
                "a Shared Access Signature is made for a resource, and the request names none",
            ));
        }
        let expiry = now().saturating_add(LIFETIME);
        let made = token(&self.policy, key.value(), &signing.scope, expiry);
        Ok(Step::Send(Said::from(made)))
    }
}
