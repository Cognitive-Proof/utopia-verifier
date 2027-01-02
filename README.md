# Utopia Verifier

A page that checks the Content Credentials (C2PA and CAWG) of **text** or **media**. Results show in
[c2pa-react-component](../c2pa-react-component) with the [CAWG plugin](../c2pa-react-cawg-component), and everything
they display is repeated at the bottom as text boxes.

c2pa-rs runs in the browser as WebAssembly. Media is never uploaded.

[`examples/`](examples/README.md) has files to try, with the result each should give.

## How text is checked

1. A manifest embedded in the text: a `C2PATextManifestWrapper`, or a delimited block in structured text.
2. A VSRMark watermark. It names a manifest, which is fetched from `lookup.utopia-world.dev` with the signed original;
   the original is validated against the manifest, then your text is compared with the original.
3. Otherwise the text is sent to the lookup service, which finds signed texts with the same wording (about 12 words or more).

## Run it

It needs `c2pa-react-component` and `c2pa-react-cawg-component` checked out beside it and built (`npm run build` in
each), the CAWG one on its `experimental/verifier` branch. It also needs `utopia-delegate` beside it, with its packages
installed: the rules for delegations are that service's own code.

```bash
npm install
npm run dev      # http://localhost:5190
npm test         # needs ../public-testfiles
npm run build
```

`npm run wasm` rebuilds `src/wasm` from `wasm/`; see `scripts/build-wasm.sh` for what that needs. It uses the
`utopia-verifier` branch of c2pa-rs, checked out at `../c2pa-rs-utopia-verifier`: the CAWG viewer's branch, plus reading
structured text signed as c2pa-org/specs-core#2664 proposes as well as the published way, and the trust registries a CAWG
identity names.

The page asks the lookup service directly (another one with `VITE_LOOKUP_URL`). The Utopia Performers Registry and the
example guild's two services send no CORS headers, so the page calls `/trust-registry/*` and `/status-lists/*` on its own
origin, and `/crls/*` for the Utopia CA. Vite proxies those in `dev` and `preview`; a production host needs the
same rules (see `vite.config.ts`).

## Trust

Three lists say whose certificates count:

| List | Where from | A signer on it shows as |
|---|---|---|
| C2PA's trust list, for signers | `public/trust`, in the page | **Verified** |
| Utopia's C2PA trust list, for signers | `trust.utopia-world.dev`, signed | **Verified in Utopia** |
| Utopia's CAWG identity trust list, for people's X.509 certificates | `trust.utopia-world.dev`, signed | a trusted identity |

`src/trustlist.ts` checks Utopia's two as `trust-list/README.md` in `utopia-world` asks: their signature against the
certificate pinned in `src/list-signer.pem`, which list it is, whether it ran out, and that it isn't older than one this
browser has seen. The page asks for them again after 10 minutes.

- If one can't be had or believed, nobody is trusted through it, and the result says that it couldn't be checked.
- An authority taken off a list stops counting for files signed before, too: the page doesn't look at a list's history.
- c2pa-rs doesn't say which list a signer was on, so a signer who isn't on C2PA's own is checked a second time with
  Utopia's added.

Nothing else is trusted, so test certificates show as untrusted or invalid.

## Agents that sign for a person

A CAWG identity can say that an agent signed for a person, and hold the permission (CAWG's draft "Delegated signing using
ZCAP", Route A). c2pa-rs checks the identity and ignores the permission. This page checks both, for the file's active
manifest, and always names the agent beside the person. `src/delegations.ts` checks that:

- the identity credential holds, and is from a service listed there: only `did:web:delegate.utopia-world.dev`
- the key that credential is about signed the permission (a temporary one, or that of the person's card), and the agent named in it signed for this very file
- the role is one the permission allows
- the file was signed while the permission ran, by the time stamp in the identity signature
- whoever can revoke the permission (`statusListIssuer`) is on that service's host

Permissions follow draft revision 3 of the CAWG ZCAP Delegation Profile, with or without its disclosure caveat. Those of earlier drafts are
not valid here.

A person can let an agent sign without being named. The page then says "someone who isn't named".

The result is **Valid permission**, **Not confirmed** (nothing is wrong, but the service isn't trusted or can't be reached,
or there is no time stamp) or **Not valid**.

### Whether the name is proven

With a valid permission, the page also looks at whether the file proves who gave it. The person can agree, in the permission
they sign, to publish their identity card or certificate. `src/person.ts` checks it, and the outcome shows wherever the name does:

| Shown | Meaning |
|---|---|
| **Name confirmed** | The card or certificate is the one they agreed to, belongs to the key that gave the permission, shows this name, and was good when the file was signed |
| **Name provisionally confirmed** | The same, but the issuer's latest list is from before the file was signed |
| **Name not confirmed** | Something couldn't be checked, and the card says what |
| **Name stated by the service only** | The permission is of the older kind, without a proof |
| **Not named** | The person agreed to sign without being named |

If any check fails, the permission is **Not valid**. "Confirmed" means that the issuer attested the name, not that it is true: a Citizen Card is
self-declared.

`src/sources.ts` has everything the page trusts and asks for this:

- the Citizenship Office: its keys, its status list and, only for a card that the list says is revoked, the date, at
  `/status/1/dates/<index>`. **It doesn't publish those dates yet: until it does, every name by a revoked card is "not
  confirmed".** They need the CORS header that the list has, also when the answer is 404.
- the Utopia CA's revocation lists. They have no CORS header, so the page asks `/crls/utopia/*` on its own origin. A list from before a
  certificate ended, or one with `expiredCertsOnCRL`, is needed for a certificate that has ended.

The tests run the profile's own 61 examples. `src/schemas` and `src/fixtures/card-evidence.json` are copies from `did-com-o-tron`:
take both again when the profile changes. `scripts/revocation-date.mjs` makes `src/fixtures/revocation-date.json`.

What it doesn't do:

- It doesn't ask whether the permission was revoked. The service stops issuing credentials then, and files signed before stay
  valid. A status list doesn't say since when, so it couldn't tell those files apart. (For a card or certificate, it does look: see above.)
- It checks that the time stamp fits the signature, but not who made it: c2pa-rs has no list of time-stamping authorities
  for identities yet.
- The service's key is read from its DID document. Once Utopia's list of such services is published, the page must take
  the services and their keys from there.
- Nobody checks the agent's name. An agent in an earlier manifest (an ingredient) is shown as not checked.

`src/fixtures/delegation.jpg` and `examples/media/agent-signed.jpg` come from `scripts/verifier-files.ts` in
`utopia-delegate`.

## Consents

Each consent in a file's active manifest is checked: every signature on it, who signed, that the person who asked for it
also signed the file, that it was given for this very content, whether it ended, and whether it was withdrawn. A
withdrawal is looked up in the registry's record or the status list the consent names. For a consent under a governance
framework, the framework's trust registry is asked whether the issuer was allowed to ask for it, and whether the status
list's publisher may publish it.
`wasm/src/consent.rs` does this with consent-a-tron's library, compiled from the checkout at `../consent-a-tron`.

- **Valid**: all of that was confirmed.
- **Not fully confirmed**: nothing is wrong, but something couldn't be confirmed, and the card says what.
- **Consent withdrawn**: the registry's signed record, or the signed status list, says so.
- **Not valid**: it was changed, isn't for this file, has ended, lacks a signature it needs, or was asked for by someone who wasn't
  allowed to.

`src/consents.ts` lists everything the page asks and trusts for this; a file can't add others:

- the consent registry `consent.utopia-world.dev`
- the identity card issuer `citizens.utopia-world.dev`, and its status list
- the governance framework `did:web:registry.cognitive-proof.com`, and the status lists at `consent.cognitive-proof.com`.
  These two don't allow browser requests, so they need the proxy rules above.

An identity card that is revoked leaves a consent "not fully confirmed": a status list doesn't say since when, so the card
may have been good when its holder signed.

Not checked: whether a signer's certificate was revoked.

## Licence

Apache-2.0 ([LICENSE](LICENSE)). Some example files have their own: see [their sources](examples/README.md#sources).
