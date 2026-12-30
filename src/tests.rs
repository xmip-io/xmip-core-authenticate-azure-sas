use std::assert_matches;
use std::sync::Arc;

use super::*;
use identity::authenticate::admit::{Admit, Answer, Gated, Inward, Opening, Proving};
use identity::authenticate::present::{Channel, Identity, Presenter, Step};
use net::http::Request;
use net::http::signing::challenge;
use present::AUTHORIZATION;
use xcore::{Secret, SecretKind, SecretName};

const RESOURCE: &str = "http://ns.servicebus.windows.net/orders";
const POLICY: &str = "RootManageSharedAccessKey";

fn secret(value: &str) -> Secret {
    let name = SecretName::new("party-x.sas").expect("the secret's name should be valid");
    Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
        .expect("the key should make a secret")
}

/// What a far end holding [`POLICY`]'s key `secret`, its clock at `at`,
/// answers `request`.
fn answered(request: &Request, at: u64) -> Answer {
    let gate = SasAuthenticator::new()
        .holding(POLICY, secret("secret"))
        .with_clock(move || at);
    let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(SasInward)];
    let admit = Gated::new(inward, Arc::new(Proving(vec![Arc::new(gate)])));
    let challenge = challenge("", request, request.body.len() as u64)
        .expect("the request should be written as a challenge");
    admit
        .exchange(SCHEME, &Opening::on(Channel::protected()))
        .expect("the Shared Access Signature should be offered")
        .step(&challenge)
}

fn refused(answer: &Answer) -> &str {
    match answer {
        Answer::Refused(why) => why,
        answer => panic!("refused: {answer:?}"),
    }
}

#[test]
fn the_mechanism_is_declared_here_as_a_shared_secret_that_authenticates() {
    let declared = mechanism();
    assert_eq!(declared.name(), "azure-sas");
    assert_eq!(declared.module(), "xmip-core-identity-azure-sas");
    assert_eq!(declared.class(), IdentityClass::SharedSecret);
    assert_eq!(declared.layer(), Layer::Transport);
    assert!(declared.authenticates());
    assert!(now() > 1_700_000_000);
}

#[test]
fn a_token_is_written_as_the_namespace_wants_it_and_reads_back() {
    let token = token(POLICY, b"secret", RESOURCE, 1_800_000_000);
    assert!(token.starts_with(
        "SharedAccessSignature sr=http%3A%2F%2Fns.servicebus.windows.net%2Forders&sig="
    ));
    assert!(token.ends_with("&se=1800000000&skn=RootManageSharedAccessKey"));
    let read = parse(&token).expect("the token should read back");
    assert_eq!(read.resource, RESOURCE);
    assert_eq!(read.expiry, 1_800_000_000);
    assert_eq!(read.policy, POLICY);
    assert_eq!(
        (read.namespace(), read.path()),
        ("http://ns.servicebus.windows.net", "/orders")
    );
    assert!(!read.signature.contains('%'), "decoded");
    assert!(parse("SharedAccessSignature sr=a&sig=b&se=soon&skn=p").is_err());
    assert!(parse("SharedAccessSignature sr=a&sig=b&se=1").is_err());
}

#[test]
fn the_presenter_makes_a_token_for_the_resource_good_for_five_minutes() {
    let held = secret("secret");
    let request = Request::new("POST", "/orders/messages").header(codec::header::HOST, "ns.local");
    let mut making = SasPresenter
        .present(
            Identity::new(POLICY, &held),
            AUTHORIZATION,
            &Channel::protected(),
        )
        .expect("the policy's key should be presented");
    let before = now();
    let challenge =
        challenge(RESOURCE, &request, 0).expect("the request should be written as a challenge");
    let Step::Send(said) = making.step(&challenge).expect("a token should be made") else {
        panic!("a token");
    };
    assert_matches!(making.step(&[]), Ok(Step::Done), "said once");
    let made =
        parse(said.text().expect("the token should be text")).expect("the token should read back");
    assert_eq!(
        (made.resource.as_str(), made.policy.as_str()),
        (RESOURCE, POLICY)
    );
    let good = before.saturating_add(LIFETIME)..=now().saturating_add(LIFETIME);
    assert!(good.contains(&made.expiry));
    let sent = request.header(
        codec::header::AUTHORIZATION,
        said.text().expect("the token should be text"),
    );
    assert_matches!(answered(&sent, before), Answer::Admitted { user, .. } if user == POLICY);
    let nowhere = net::http::signing::challenge("", &Request::new("POST", "/"), 0)
        .expect("the request should be written as a challenge");
    let mut making = SasPresenter
        .present(
            Identity::new(POLICY, &held),
            AUTHORIZATION,
            &Channel::protected(),
        )
        .expect("the policy's key should be presented");
    assert!(making.step(&nowhere).is_err(), "a token is for a resource");
    let nobody = SasPresenter
        .present(
            Identity::new("", &held),
            AUTHORIZATION,
            &Channel::protected(),
        )
        .err()
        .expect("a key presented for no policy should be refused");
    assert!(nobody.message.contains("party-x.sas"), "{nobody}");
    let clear = SasPresenter
        .present(
            Identity::new(POLICY, &held),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .err()
        .expect("no token should be made for a clear channel");
    assert!(clear.message.contains("this one is clear"), "{clear}");
}

#[test]
fn a_wrong_key_an_expired_token_and_another_resource_are_each_refused_by_subcode() {
    let sent = |key: &str, resource: &str, expiry: u64| {
        let token = token(POLICY, key.as_bytes(), resource, expiry);
        Request::new("POST", "/orders/messages").header(codec::header::AUTHORIZATION, &token)
    };
    assert_matches!(
        answered(&sent("secret", RESOURCE, 2_000), 1_000),
        Answer::Admitted { .. }
    );
    assert!(refused(&answered(&sent("wrong", RESOURCE, 2_000), 1_000)).contains("Refused"));
    assert!(refused(&answered(&sent("secret", RESOURCE, 1_000), 1_000)).starts_with("40102"));
    let elsewhere = "http://ns.servicebus.windows.net/invoices";
    let other = answered(&sent("secret", elsewhere, 2_000), 1_000);
    let other = refused(&other);
    assert!(other.contains("another resource"), "{other}");
    let by_other = token("other", b"secret", RESOURCE, 2_000);
    let request = Request::new("POST", "/orders").header(codec::header::AUTHORIZATION, &by_other);
    assert!(refused(&answered(&request, 1_000)).contains("Refused"));
    assert!(refused(&answered(&Request::new("POST", "/"), 1_000)).starts_with("40105"));
    let bare = Request::new("POST", "/").header(codec::header::AUTHORIZATION, "Bearer x");
    assert!(refused(&answered(&bare, 1_000)).starts_with("40104"));
    let gate = SasAuthenticator::new().holding(POLICY, secret("secret"));
    assert!(!format!("{gate:?}").contains("secret"), "never the key");
}
