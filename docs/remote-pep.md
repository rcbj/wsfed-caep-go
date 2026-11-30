<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# The embedded PEP

`wsfed.Create` starts an [iya-pep-go](https://github.com/rcbj/iya-pep-go) PEP when `wsfed.json` has a `pep` object. The module is `github.com/rcbj/iya-pep-go` (package `pep`). `pdpUrl` defaults to the identity provider's entityID. `application` defaults to the realm. `mode` defaults to `local`: the PEP caches this application's policies and decides in this process. `central` asks iya-sts for every decision. Only a Permit is HTTP 200. A Deny and every failure, including no `pep` section, are 403.

The PEP's key is its own. A key whose RFC 7638 thumbprint (`pep.PEMThumbprint`) equals the relying party's `privateKey`, or the Shared Signals TLS client key, is refused. A key that cannot be thumbprinted is refused as well.

## What the demo asks

| Request | Access | Signed out | Signed in |
|---|---|---|---|
| `GET /orders/{id}` | read `order` `{id}` | 401 | Permit only when the sign-in has an `acr` |
| any other method on `/orders/{id}` | write `order` `{id}` | 401 | 403 |
| `GET /attribute-protected` | read `attribute-protected` `attr1` | 401 | Permit only when directory attribute `attr1` is `abc123` |

The navigation links those two pages. The page shows the username. `subject.acr` in the AuthZEN catalogue is `urn:example:acr`, which is the assertion's authentication-context class. `attr1` is not a claim. The PEP asks iya-sts's PIP for it.

Add Subject and Remove Subject are on unless `ssf.addSubjects` is false. Sign-in adds the person. The person's last sign-in ending removes them. A refusal is counted once and the sign-in still succeeds. When the PEP wants policy events (local mode, or a central Permit cache), start also adds the application subject and does not remove it. The receiver asks for `urn:iya:sts:secevent:event-type:pep-policies-changed` and hands a verified event to the PEP.

## Install

`scripts/configure_iya_sts.py --pep` (local) or `--pep central` does the account, the key, the binding, the catalogue row, and the application's own policy. `--pep-name` defaults to `pep-wsfed-demo`. The key is `generated/pep-key.pem` (mode 0600), named in the section as `file:generated/pep-key.pem`. The script does not print the key. The certificate request's common name is the PEP account name.

With an `ssf` block the script asks the realm to issue `ssf.clientCertificate` and `ssf.clientKey` (`issue-tls-client-certificate`, `ec-p256`, label `wsfed-caep-go demo SSF receiver`). The certificate's common name is the application identifier, the realm URL this relying party is registered at. It is not `CN=localhost` and it is not another language's demo name. The one-time PKCS#12 password is not printed. `generated/ssf-client.key` is mode 0600.

`attr1=abc123` is set only when `--pep` is present, with an `admin:security` token. A run without `--pep` does not call those paths.

```bash
python3 scripts/configure_iya_sts.py --idp https://127.0.0.1:18561 --public-url http://127.0.0.1:18661 --pep
```

Rebuild the demo image after that. The image build downloads `github.com/rcbj/iya-pep-go`. The base image stays `golang:1.27-bookworm`.

`GET /pep-status` is the PEP's status, or `{"configured": false}`. `GET /live-status` includes that status when a PEP is configured. Neither answer carries a key or a token.

`python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) registers with `--pep local` and, after the sign-in, requires `GET /orders/42` and `GET /attribute-protected` to be permitted and a write of the order to be denied. The ordinary nightly run does not pass `--pep`. Ports stay `18561` and `18661`.
