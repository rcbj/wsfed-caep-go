<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (the `*wsfed.Login` the relying party validated) may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is the shared [`iya-pep-go`](https://github.com/rcbj/iya-pep-go) module (`github.com/rcbj/iya-pep-go`, package `pep`); this library builds it from your configuration, turns the WS-Federation sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP never permits by default. A decision is a Permit, a Deny or Unavailable, and Unavailable (no policy held yet, iya-sts unreachable or answering badly, an engine fault, or a panic while deciding, which the PEP catches) must be treated as a refusal. Every PEP failure is a 403: `Decision.HTTPStatus()` is 200 for a Permit and 403 for a Deny and an Unavailable alike. `Decide` never returns an error.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Build | `-tags iyapep` | `-tags iyapep` (both modes are always compiled in) |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is Unavailable, and a Permit cache is emptied | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request: `local` maps the request through the realm's catalogue exactly as iya-sts does, and its engine is held to iya-sts's conformance corpus (in iya-pep-go's own tests). A section without `mode` is `local`.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

**For the demo, one command does steps 1 to 6**: `python3 scripts/configure_iya_sts.py --pep` (a bare `--pep` is `local`; `--pep central` selects central). See *The demo* below.

### 1. Register the application

Register the WS-Federation relying party in iya-sts as usual; `scripts/configure_iya_sts.py` does it for the demo. Note its identifier, the realm (wtrealm): it is the `application` the PEP is bound to by default.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<the realm>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own**: this library refuses a configuration where it is `privateKey` (the relying party's decryption key, which signs nothing in WS-Federation) or the signals receiver's TLS client key (see *Credentials*).

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make `acr` available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `ResourceProperties`, `ActionProperties` and `Context` members you put on a `pep.Access`. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`; anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

For an application that enforces no fine-grained authorization, a root that permits `read` on an `order` when the person's `acr` arrived, and denies everything else, can be written in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll, and the application's page in the console warns about it.

## The dependency: optional, and pinned

**The PEP is compiled only with the `iyapep` build tag**, the Go counterpart of the Rust library's optional `pep` feature:

```bash
go build -tags iyapep ./...      # with the embedded PEP
go build ./...                   # without: nothing links iya-pep-go
```

- **Without the tag** this library does not import `github.com/rcbj/iya-pep-go`, so an application that does not want the PEP does not link it (`go list -deps` names no `iya-pep-go` package). `RelyingParty.Pep`, `Decide`, `DecideSession`, `wsfed.PepSubject` and `wsfed.StatusMap` exist only with the tag; `EmbeddedPEP`, `PepStatus` and `Stop` exist in both builds (nil, nil and a no-op without a PEP). A configuration with a `pep` section is refused when the relying party is created, never ignored, because ignoring it would leave the pages it guards unguarded: `pep is configured, and this build has no embedded PEP: build with -tags iyapep (github.com/rcbj/iya-pep-go)`.
- **One `-tags iyapep` enables it in every rcbj Go library at once**, since a Go build tag is not scoped to a module.
- **The module is required by its released version.** `go.mod` names a tagged release of iya-pep-go (`v0.1.0`), never a commit or a branch; `go.sum` holds its hash. There is no `replace` to a local path. To move it:

```bash
GOPROXY=https://proxy.golang.org,direct go get github.com/rcbj/iya-pep-go@<version>
```

- **The images include it.** The Docker test stage runs `go test ./...` and then `go test -tags iyapep ./...`, and the image's binaries (`wsfed-demo`, and the `wsfed-caep` command line) are built with the tag. A missing module fails the build, and the PEP tests do not skip.

## Configure

Add a `pep` section to `wsfed.json`. The PEP is off unless it is present.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2): 1 to 128 characters of `[A-Za-z0-9._-]`. |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key in PEM, as a path (a `file:` prefix is allowed); a relative one is read from the configuration file's directory. Inline PEM text is refused, because the PEP reads the file again when the key rotates. |
| `pdpUrl` | the identity provider's metadata entityID | iya-sts, with `/realm/<id>` for a realm. iya-sts publishes its realm's issuer as the entityID, which is the service's base with that prefix. |
| `application` | `realm` (the wtrealm) | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | the library's `signals` | Whether a signal stream hands over policy-change events. With it on, the PEP starts as `down` until the receiver reports the stream. |
| `pollIntervalMs` | 15000 (1000 to 86400000) | `local`: the poll period while the stream does not carry the event (no stream, `down` or `excluded`). |
| `fallbackPollMs` | 300000 (1000 to 86400000) | `local`: the poll period while the stream carries the event (`requested`), in case one is lost. |
| `heartbeatIntervalMs` | 30000 (1000 to 86400000) | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off; at most 60000) | `central` only: reuse a Permit for this long. The policy-change event clears it, and so does a failed evaluation or heartbeat: none is served again until iya-sts answers an evaluation. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | `idpCa`, when it is PEM text | PEM trust anchors for iya-sts's TLS, added to the system roots. A block that is not a certificate refuses the configuration. |
| `timeoutMs` | 10000 (100 to 86400000) | Per request to iya-sts. |

An unknown member is refused, so a misspelt one doesn't quietly fall back to a default. A number must be an integer, and a legal 0 stays 0. `wsfed.Create` and `wsfed.FromFile` start the PEP after the identity provider's metadata is read; starting returns even when iya-sts is down. `party.Stop()` stops it.

## Decide

```go
import (
	pep "github.com/rcbj/iya-pep-go"
	"github.com/rcbj/wsfed-caep-go/wsfed"
)

party, err := wsfed.FromFile("wsfed.json", nil) // registers the PEP and, in local mode, pulls

// After the reply is validated into login, and receiver.Track(sessionID, login, expiresAt):
access := pep.Access{}.Of("read", "order", orderID)
decision := party.DecideSession(receiver, sessionID, login, access)
status := decision.HTTPStatus() // 200 for a Permit, 403 for anything else
switch decision.Kind() {
case pep.KindPermit:
	serve(decision.Obligations())
default: // pep.KindDeny, pep.KindUnavailable: fail closed
	forbidden(status, decision.Why())
}
// Without a receiver: party.Decide(login, access)
```

Answer the request with `decision.HTTPStatus()` rather than your own mapping, so a failure can never become anything but a 403. Whether the person is signed in at all (a 401) is your question, asked before the PEP's.

`pep.Access{}.Of(action, resourceType, resourceID)` carries the AuthZEN action and resource. Add `ResourceProperties`, `ActionProperties` or `Context` members as your policy needs them, each declared in the catalogue (step 4). The PEP always sets `context.application` to the bound application, whatever you put there.

**The subject** comes from the sign-in, never from a request header (`wsfed.PepSubject`):

- **id:** the `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` claim, else the NameID. iya-sts puts the directory username in both. The `nameidentifier` claim is the opaque `sub` and is never the id.
- **properties:** each attribute keyed by its FriendlyName, else the last segment of its Name (`emailaddress`, `role`), because a catalogue property can't be a URI; plus `acr` (AuthnContextClassRef), `amr` (the `authenticationmethod` claim, always an array) and `auth_time` (AuthnInstant, epoch seconds). Empty values are skipped.

Only the properties the catalogue declares are sent.

**Ended sessions.** `party.DecideSession(receiver, sessionID, login, access)` is a Deny without asking when the session isn't tracked, is past the expiry it was tracked with, was ended by a Shared Signals event such as CAEP `session-revoked`, or is past the assertion's `SessionNotOnOrAfter`.

**Without a `pep` section**, every decision is Unavailable (`no pep section is configured`, a 403).

### Obligations

A Permit can carry obligations, which your application must carry out before it grants the access (for example a `step-up` to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A Permit carrying any other obligation is turned into a Deny, so an obligation is never silently dropped. Advice (`decision.Advice()`) can be ignored.

```json
"pep": { "name": "pep-orders", "assertionKey": "pep-key.pem", "supportedObligations": ["step-up"] }
```

## Receive policy-change events

In `local` mode, and in `central` mode with a Permit cache, the PEP wants to hear when the policies change. Give the receiver the PEP in `ReceiverOptions.Pep`. It also refuses a PEP key that is its own TLS client key.

```go
receiver, err := wsfed.NewSignalsReceiver(transmitterURL, onEnd, &wsfed.ReceiverOptions{
	TLS: tls,
	Pep: party.EmbeddedPEP(),
})
```

The receiver then asks its stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and hands the event to the PEP. A stream that already exists (made before the `pep` section was added, or while the PEP was `central`) is updated with `PATCH` to ask for the event too; if the transmitter refuses, the receiver still starts, the refusal goes to the receiver's log (`ReceiverOptions.Log`, at `Error`), and the PEP's heartbeat reports the event as `excluded`. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents. An event naming another PEP is ignored.

The same receiver tells the transmitter which people it cares about. When a local session is tracked it calls Add Subject, and when a person's last local session ends (sign-out, or a session an event ended) it calls Remove Subject. The calls follow SSF 1.0 §8.1.3.2–8.1.3.3 and are made only when the transmitter publishes those endpoints. A refusal is counted and logged and never fails the sign-in. `ReceiverOptions.AddSubjects` (nil means on) turns this off; the demo sets it from `ssf.addSubjects`. Because iya-sts narrows a stream that names subjects to those subjects, and `pep-policies-changed` is about the application, a receiver given a PEP that wants the event also adds the application (`{format: opaque, id: <application>}`) when it starts, and never removes it. Otherwise the first sign-in would stop the policy events.

The receiver keeps the PEP's view of the stream current: `requested` (or `excluded`) when it starts and after each poll that succeeds, `down` after a poll that fails and once `Stop()` is called. A `local` PEP polls at `pollIntervalMs` while the stream is not `requested`, so a change still arrives while the stream cannot carry it, and the heartbeat reports the state.

## Operate it

- **Health.** `party.Pep().Status()` reports whether the PEP is registered and running, whether it holds a policy (`HoldsPolicy`, `SyncToken`), its decision counters and its current problems (`LastError`). `party.PepStatus()` (and `wsfed.StatusMap`) gives the same as a JSON-ready map, nil without a PEP. Neither holds a secret, so either is safe on a health page.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind (`embedded`), application, mode, protocol version and whether its stream carries policy-change events. The application's page lists the PEPs bound to it.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential` (add `revokePrevious: true` to retire the old one), replace the file, and call `party.Pep().ReloadKey()`, or wait: the file is checked every 30 seconds. The tokens bound to the old key are dropped.
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts (`authzen.remote.decision`). In `central` mode iya-sts records its own.

## Credentials

### The application's own credentials

The relying party's WS-Federation key pair (`privateKey`, `certificate`) and its Shared Signals client certificate (`ssf.clientCertificate`, `ssf.clientKey`, issued by the realm) belong to the application, not the PEP. The PEP uses neither, and the library makes sure it can't (below).

### The embedded PEP's credentials

**The service account.** The PEP signs in as a service account of its own (step 2): `pep-wsfed-caep-go-demo` in the demo (`--pep-name`), with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. The install script creates it only when `GET /admin-api/users?user=` says it doesn't exist.

**The key.** `pep.assertionKey`, an EC P-256 private key in PEM (RSA of 2048 bits or more is accepted). In the demo it is `demo/generated/pep-key.pem`, made with `openssl genpkey` and created 0600, named in the section as `file:generated/pep-key.pem`. It is never printed and never in the image. Only its certificate request (`CN=<name>`) leaves the machine, to `POST /admin-api/xacml/issue-pep-credential` with `application` = the realm. That certifies the key for the account and binds the PEP to the application in one call; `set-pep-application` binds it again on its own.

**What the key authenticates.** iya-pep-go signs an RFC 7523 self-assertion with it, through the client `sts-remote-pep` (`clientId`), at iya-sts's token endpoint (`grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`). It receives DPoP-bound (RFC 9449) access tokens and signs every DPoP proof with the same key. There is one token per audience:

| Scope | Resource | Calls |
|---|---|---|
| `xacml:pep` | `<pdpUrl>/xacml/pep` | registration, heartbeat, the catalogue, the policy pull (`local`), and the PIP (`local`) |
| `xacml:pep-audit` | `<pdpUrl>/admin-api` | decision records (`local`) |
| `authzen:evaluate` | `<pdpUrl>/access/v1` | the evaluation (`central`) |

A changed key file drops every token. iya-pep-go logs and returns no token, key or proof.

**Separate from the application's keys.** `wsfed.Create` refuses a `pep.assertionKey` that is `privateKey` (`pep.assertionKey is the relying party's privateKey (its decryption key); the PEP needs a key of its own`), and `wsfed.NewSignalsReceiver` refuses one that is the receiver's TLS client key (`the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own`). Both compare RFC 7638 thumbprints, and a key that cannot be thumbprinted is refused too. The PEP's tokens are bound to its key, so a shared key would let whoever holds the application's key obtain the PEP's tokens and act as the PEP.

**Rotation.** The install script's `--pep` keeps an existing account and key and only binds them again, so it is safe to run as often as you like. To replace the key, delete `demo/generated/pep-key.pem` and run `--pep <mode>` again (a new key is made and certified), then revoke the old certificate on **Protocols → XACML → Remote PEPs**. Done by hand, *Operate it* above has the steps.

### Install-time only

The install script's management token comes from `sts-api-client`'s secret (`ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`, from the environment only, never stored or printed), with `admin:read admin:write`. Defining `attr1` alone uses a second token with `admin:read admin:security`. The PEP never sees either.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and it refuses an `/admin-api` operation its index marks (`transaction: {"type":"api"}`, such as `roles/add-member` and `users/set-password`) unless the call carries an `Iya-Transaction-ID`. The install script reads `GET /admin-api` once and, before each marked call, creates a fresh identifier (`POST /admin-api/transactions` `{"operation":"<operationId>","type":"api"}`) with the same access token that makes the call, and sends it as that header; each identifier is used once and never printed. With no index, or a create iya-sts refuses (an older iya-sts answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If it is then refused with `transaction_required`, the script stops and says what to do: run an iya-sts that lets a client-credentials token create an identifier (rcbj/iya-sts#2761), or set the realm's `transactions.enforce` to `warn`.

### Trust material

`pep.tlsCa` defaults to `idpCa` when that is PEM text: the iya-sts listener CA chain the install script saves. The PEP verifies iya-sts's TLS with it on every call. A `pep-policies-changed` event is only a hint, verified as a SET by the receiver, and the PEP pulls with its own credential.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| The configuration is refused: `this build has no embedded PEP` | The binary was built without `-tags iyapep`. Rebuild with the tag, or remove the `pep` section. |
| Every decision Unavailable, `Status().Registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application (iya-sts `STS-XACML-0338`, `0339`). Repeat step 3 with the right `application`. |
| Unavailable, and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps` (steps 2 and 3). |
| Unavailable with "no policy" (`local`) | The first pull hasn't succeeded. Check `Status().LastError`: a 403 on the policy pull (`STS-XACML-0343`) means the PEP isn't registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 (`STS-XACML-0340`) | The iya-sts release doesn't support this PEP's protocol version. Upgrade iya-sts, or move to a newer iya-pep-go release. |
| A Deny saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| A Deny although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream doesn't carry the event, so only the `fallbackPollMs` poll brings the change. Check the console's *policy-change events* column, `ssfAllowedEvents` (step 6), and the receiver's log for a refused stream update. |
| The configuration is refused for the assertion key | It is `privateKey` or the receiver's TLS client key, or it is inline PEM text. The PEP needs a key file of its own. |

## The demo

The demo image is built with `-tags iyapep`. When `demo/wsfed.json` has a `pep` section, the demo asks the PEP before it serves two pages:

| Request | Access | Signed out | Signed in |
|---|---|---|---|
| `GET /orders/{id}` | `read` `order` `{id}` | 401 | 200 only when the sign-in has an `acr` |
| any other method on `/orders/{id}` | `write` `order` `{id}` | 401 | 403 |
| `GET /attribute-protected` | `read` `attribute-protected` `attr1` | 401 | 200 only when the directory attribute `attr1` is `abc123`, which the PEP asks iya-sts's PIP for: it is not in the assertion |

A signed-in answer is the decision's `HTTPStatus()`, and the page says whether the PEP permitted, denied or could not decide. With a receiver running, both pages use `DecideSession`, so a session an event ended is a Deny. The navigation links the two pages. `GET /pep-status` is the PEP's status as JSON, or `{"configured": false}`, and `GET /live-status` carries it under `pep`; neither carries a key or a token. A demo built without the tag has no PEP: its two pages answer 403 with *No decision*.

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Ask for a verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point. `GET /pep-status` is that status as JSON.

The install script sets the demo up with its PEP in one command, after registering the relying party:

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

It does steps 2 to 6 above through the management API (a bare `--pep` is `local`): the service account `pep-wsfed-caep-go-demo` (`--pep-name` to choose another) in `remote-peps`; a P-256 key made with your `openssl` in `demo/generated/pep-key.pem` (0600, never printed, kept out of the image), certified with `issue-pep-credential` and bound to the demo's application; the catalogue row `subject.acr` → `urn:example:acr`; the application's **own** policy, enforced (`fga-create-policy`, `import-alfa`, `fga-enable`), which permits `read` on an `order` when the sign-in carried an `acr`, and `read` on `attribute-protected` when the person's `attr1` is `abc123`, and denies everything else; `pep-policies-changed` in `ssfAllowedEvents` if the application restricts its events. It never touches the realm root. Finally it writes the `pep` section (`name`, `mode`, `assertionKey: file:generated/pep-key.pem`) into `demo/wsfed.json`, keeping everything else. `--dry-run` lists the calls.

With a test user (the default, `wsfed-caep-go-demo-user`), `--pep` also gives that user `attr1=abc123`. Defining the realm's custom attribute `attr1` is a Security Administrator's change, so the script makes that one call with a second token carrying `admin:security`; a run without `--pep` does not call those paths.

Run it again, for example with `--pep central` to switch modes: the account and the key are kept and the binding is set again. The application's policy is rewritten to the script's current version while its PolicyId is the script's own (`urn:example:wsfeddemo-orders`); a policy under any other PolicyId is left as it is, so your edits survive. Rebuild the demo image after the script writes the section.

The demo's pages are tested at two levels. `go test` (`demo/app_test.go`) drives the demo's handler: 401 for both pages signed out, and, signed in with no `pep` section, 403 with *No decision* and `GET /pep-status` `{"configured": false}`. `python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) registers the demo with `--pep local` against a fresh iya-sts and, after the sign-in, requires `GET /orders/42` and `GET /attribute-protected` to be permitted and a write of the order to be denied. It runs `local` only, with one user.

## Testing that both modes agree

The two modes are held to one answer in iya-pep-go, not in this library: its `authzen_cases_test.go` runs the AuthZEN table the service and the container PEP are held to through a `local` PEP against a stub, and its corpus tests hold the engine to iya-sts's conformance corpus. This library's `wsfed/pep_test.go` holds its own side with a stub identity provider and a stub PDP: the subject built from a sign-in, the key refusals, `central` and `local` failing closed and then deciding (a Permit in `local` once the policy is pulled), ended and untracked sessions, and the receiver's policy-event request, subjects and stream state.

This library has no AuthZEN table of its own and no live run that compares a `central` and a `local` PEP against one iya-sts (the Rust library has `src/test_authzen.json` and `scripts/live_authzen.py`).

## See also

- [`iya-pep-go`'s README](https://github.com/rcbj/iya-pep-go#readme): the package's own API and every configuration member, with its range.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*: the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
- The Rust library's [remote PEP page](https://github.com/rcbj/wsfed-caep-rust/blob/develop/docs/remote-pep.md), the reference this one follows.
