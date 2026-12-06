# xmip-core-authenticate-azure-sas

Authenticate by the Shared Access Signature every `servicebus.windows.net` namespace takes, both sides: a token a Location sends, made with the shared access policy key a Party holds, and a far end's token read into a claim the gates check. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

A token says three things:

- the resource it is good for;
- when it stops being good;
- which policy's key made it.

It is written `SharedAccessSignature sr=<resource>&sig=<signature>&se=<expiry>&skn=<policy>`. The signature is HMAC-SHA256 under the policy's key over the percent-encoded resource, a line feed and the expiry. Service Bus and Event Hubs sign this way at the same namespaces.

- **Outward**, `SasPresenter` presents an `azure-sas` identity in HTTP's `Authorization: SharedAccessSignature` (ADR-0019 clause 3). Its value is the policy and its secret the policy's key, as the portal shows it.
- **Inward**, `SasInward` reads a far end's token into a claim. It first refuses a token for another resource than the request is for. `SasAuthenticator` then refuses an expired token and checks the signature against the key it holds for the policy, in constant time. A refusal carries Service Bus's own subcode.

**A token a Location sends is good for 300 seconds** (`LIFETIME`), five minutes from the moment it is made. That is long enough for a request and short enough that a token read in transit is soon worth nothing.

A transport hands the request to both sides as one challenge (`net::http::signing`): the scope's line, the resource the token is for, then the head as it travels. Neither the body nor the request is signed. A token is good for every request at its resource until it expires, and TLS is what keeps it from being read on the way.

The module declares its own mechanism, `azure-sas`, a shared secret that authenticates at the transport (`mechanism()`). It is the mechanism's computation in its own module (the owner, 2026-12-04: *Each authentication should be in its module aka repo*). A transport keeps only what frames the token, and links no mechanism (ADR-0068).

`xmip-service` links the presenter, behind `authenticate-azure-sas`, which the Event Hubs and Service Bus transports bring. The inward side serves the tests' far ends alone (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
