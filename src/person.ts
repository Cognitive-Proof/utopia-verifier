// Who an agent signed for: whether the card or certificate in the file proves the name. The rules are those under "Card
// evidence" and "Outcomes" in the CAWG ZCAP Delegation Profile, draft revision 3 (did-com-o-tron,
// docs/protocols/cawg-zcap-delegation-1.0.md). The permission itself has been checked before: src/delegations.ts.
import { Validator, type Schema } from '@cfworker/json-schema'
import type { DelegationCheck } from 'c2pa-react-cawg-component'
import { didWebHost, type Use } from '../../utopia-delegate/src/zcap/profile'
import { didOf, isDidKey, jcs, methodOf, proofHolds, publicKeyOf, utf8, type Bytes } from '../../utopia-delegate/src/zcap/proof'
import cardSchemas from './schemas/card-evidence.schema.json'
import credentialSchemas from './schemas/delegated-ica.schema.json'

export type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)

export type Checks = DelegationCheck['checks']
/** `invalid`: then the whole delegation is. The others are as the profile has them. */
export type PersonResult = {
  outcome: 'confirmed' | 'provisional' | 'asserted' | 'undetermined' | 'not_named' | 'invalid'
  /** Who confirms the name. */
  by?: string
  checks: Checks
}

/** What only the engine can tell. See wasm/src/evidence.rs. */
export type EvidenceQuestion =
  | { about: 'card'; card: unknown; didDocument: unknown; contexts: Record<string, unknown> }
  | { about: 'statusList' | 'revocationDate'; document: unknown; didDocument: unknown }
  | { about: 'statusBit'; encodedList: unknown; index: number }
  | { about: 'certificates'; chain: unknown; crls: string[] }
export type EvidenceEngine = (question: EvidenceQuestion) => Promise<unknown>

/** What certificates and revocation lists say. Times are in seconds. */
type Chain = {
  key: string | null
  commonNames: string[]
  emptySubject: boolean
  uris: string[]
  holds: boolean
  trusted: boolean
  authority: string
  certificates: { notBefore: number; notAfter: number; root: boolean; crl: Crl | null }[]
}
type Crl = { from: number; until: number | null; complete: boolean; keepsFrom: number | null; revoked: { at: number; compromised: boolean; since: number | null } | null }

/** A kind of card that can name a person. Its schema lists everything it may show. */
export type CardType = {
  schema: 'citizenCard' | 'nameCard'
  name: string[]
  provider: { id: string; name: string }
  /** The issuers this page trusts for it. */
  issuers: string[]
  /** What its fields mean, by the address of the context. */
  contexts: () => Promise<Record<string, unknown>>
}

/** Where the page gets what isn't in the file. None of it may come from the file. */
export type Sources = {
  /** By the card's second type. */
  cards: Record<string, CardType>
  didDocument(did: string): Promise<Obj | undefined>
  /** A card issuer's latest list, or its date for one card. `null` if there is no such document, `undefined` if it couldn't be had. */
  list(url: string): Promise<Obj | null | undefined>
  /** The latest revocation lists of the certificate authorities, in base64. */
  crls(): Promise<string[]>
  now(): number
}

/** A check that can't be done is `undefined`. 'for now': it passes by a list from before the file was signed. */
type Passed = boolean | 'for now' | undefined
type Result = { passed: Passed; text: string }

const MINUTES = 60_000
const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

const validators = new Map<string, Validator>()
function fits(schemas: { $defs: object }, definition: string, value: unknown): boolean {
  const key = `${schemas === cardSchemas}/${definition}`
  let validator = validators.get(key)
  if (!validator) validators.set(key, (validator = new Validator({ $ref: `#/$defs/${definition}`, $defs: schemas.$defs } as Schema, '2020-12')))
  return validator.validate(value).valid
}

const time = (value: unknown) => (typeof value === 'string' ? Date.parse(value) : NaN)
const fromBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0)) as Bytes

/** SHA-256 of the JCS, as the permission names the evidence. */
export async function digestOf(value: unknown): Promise<string> {
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(jcs(value))))
  return btoa(String.fromCharCode(...hash)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

const originOf = (did: string) => `https://${didWebHost(did)}`

// ---- Revoked before signing? ----

/** When something stopped being good, in milliseconds. `since` is when a stolen key was first at risk. */
type Revocation = { at: number; compromised: boolean; since?: number }

/** `what` is "card" or "certificate". */
function judge(what: string, signedAt: number, listedAt: number, revoked: Revocation | undefined): Result {
  if (!revoked) {
    return listedAt > signedAt
      ? { passed: true, text: `The ${what} wasn’t revoked, by its issuer’s list of ${when(listedAt)}` }
      : { passed: 'for now', text: `The ${what} wasn’t revoked, by its issuer’s list${Number.isFinite(listedAt) ? ` of ${when(listedAt)}. That is from before the file was signed` : ', which doesn’t say when it was made'}, so a later revocation may not show yet: check again later` }
  }
  const { at, compromised, since } = revoked
  if (at <= signedAt) return { passed: false, text: `The ${what} was revoked on ${when(at)}, before the file was signed` }
  if (since !== undefined && since <= signedAt) return { passed: false, text: `The ${what}’s key was in the wrong hands since ${when(since)}, before the file was signed` }
  if (listedAt <= signedAt) return { passed: undefined, text: `Its issuer’s list, from before the file was signed, already has the ${what} as revoked, but the date given is later: ${when(at)}. Check again later` }
  if (compromised && since === undefined) return { passed: undefined, text: `The ${what} was revoked on ${when(at)} because its key was stolen, perhaps before the file was signed` }
  return { passed: true, text: `The ${what} was good when the file was signed. It was revoked later, on ${when(at)}` }
}

/** Whether a card issuer's document is its own, in time, and at its own address. A date of revocation has no end. */
async function authentic(document: Obj, url: string, issuer: string, didDocument: Obj | undefined, about: 'statusList' | 'revocationDate', now: number, engine: EvidenceEngine) {
  const [from, until] = [time(document.validFrom), time(document.validUntil)]
  if (document.id !== url || document.issuer !== issuer || !(from <= now + 5 * MINUTES) || !(about === 'revocationDate' || now < until)) return false
  return isDidKey(issuer) ? signedByKey(document, issuer) : didDocument !== undefined && (await engine({ about, document, didDocument })) === true
}

/** An eddsa-jcs-2022 proof by the did:key itself. */
async function signedByKey(document: Obj, did: string): Promise<boolean> {
  const proof = isObj(document.proof) ? document.proof : {}
  return proof.proofPurpose === 'assertionMethod' && proof.verificationMethod === methodOf(did) && (await proofHolds(document, publicKeyOf(did)))
}

/** When the issuer last looked. A list can be signed long before it becomes valid, and then knows nothing of what happened in between. */
function listedAt(list: Obj): number {
  const made = [list.proof].flat().map((proof) => (isObj(proof) ? time(proof.created) : NaN))
  const at = Math.min(time(list.validFrom), ...made)
  return Number.isNaN(at) ? -Infinity : at
}

async function cardStatus(card: Obj, signedAt: number, didDocument: Obj | undefined, sources: Sources, engine: EvidenceEngine): Promise<Result> {
  const open = (text: string): Result => ({ passed: undefined, text: `Whether the card was revoked before the file was signed isn’t known: ${text}` })
  const entry = card.credentialStatus as Record<string, string>
  const url = entry.statusListCredential
  const issuer = card.issuer as string
  const index = Number(entry.statusListIndex)

  const list = await sources.list(url)
  if (!list) return open('its issuer’s list couldn’t be read')
  const subject = isObj(list.credentialSubject) ? list.credentialSubject : {}
  const isList = [list.type].flat().includes('BitstringStatusListCredential') && subject.type === 'BitstringStatusList' && subject.statusPurpose === 'revocation'
  if (!isList || !(await authentic(list, url, issuer, didDocument, 'statusList', sources.now(), engine))) return open('its issuer’s list isn’t signed by it, or is out of date')
  const bit = await engine({ about: 'statusBit', encodedList: subject.encodedList, index }).catch(() => undefined)
  if (typeof bit !== 'boolean') return open('its issuer’s list can’t be read')
  if (!bit) return judge('card', signedAt, listedAt(list), undefined)

  // Only now: asking tells the issuer which card this is about
  const address = `${url}/dates/${entry.statusListIndex}`
  const date = await sources.list(address)
  if (date === null) return open('it is revoked, and its issuer doesn’t publish since when')
  if (!date) return open('it is revoked, and the date couldn’t be read')
  const about = isObj(date.credentialSubject) ? date.credentialSubject : {}
  const isDate = fits(cardSchemas, 'revocationDate', date) && about.id === url && about.statusListIndex === entry.statusListIndex
  if (!isDate || !(await authentic(date, address, issuer, didDocument, 'revocationDate', sources.now(), engine))) return open('it is revoked, and the date isn’t signed by its issuer for this card')
  return judge('card', signedAt, listedAt(list), {
    at: time(about.revokedAt),
    compromised: about.keyCompromised === true,
    since: about.compromisedSince === undefined ? undefined : time(about.compromisedSince),
  })
}

function certificateStatus({ certificates }: Chain, signedAt: number, now: number): Result {
  let worst: Result | undefined
  const rank = (passed: Passed) => [false, undefined, 'for now', true].indexOf(passed)
  for (const { root, crl, notAfter } of certificates) {
    if (root) continue
    const open = (text: string): Result => ({ passed: undefined, text: `Whether the certificate was revoked before the file was signed isn’t known: ${text}` })
    const result = !crl
      ? open('its authority’s revocation list couldn’t be read')
      : !crl.complete
      ? open('its authority’s revocation list is only a part')
      : crl.from * 1000 > now + 5 * MINUTES || crl.until === null || now >= crl.until * 1000
      ? open('its authority’s revocation list is out of date')
      : crl.from > notAfter && (crl.keepsFrom === null || crl.keepsFrom > notAfter)
      ? open('it has ended, and its authority’s list doesn’t keep those')
      : judge('certificate', signedAt, crl.from * 1000, crl.revoked ? { at: crl.revoked.at * 1000, compromised: crl.revoked.compromised, since: crl.revoked.since === null ? undefined : crl.revoked.since * 1000 } : undefined)
    if (!worst || rank(result.passed) < rank(worst.passed)) worst = result
  }
  return worst ?? { passed: false, text: 'The certificate is an authority’s own' }
}

// ---- The evidence ----

async function checkCard(card: Obj, principal: string, identity: Obj, signedAt: number, sources: Sources, engine: EvidenceEngine): Promise<{ by?: string; results: Result[] }> {
  const kind = Array.isArray(card.type) && typeof card.type[1] === 'string' && Object.hasOwn(sources.cards, card.type[1]) ? sources.cards[card.type[1]] : undefined
  const subject = isObj(card.credentialSubject) ? card.credentialSubject : {}
  const holder: Result = { passed: subject.id === principal, text: subject.id === principal ? 'The card is for the key that gave the permission' : 'The card belongs to somebody else than whoever gave the permission' }
  if (!kind) return { results: [holder, { passed: undefined, text: 'The card is of a kind this page doesn’t know' }] }
  if (!fits(cardSchemas, kind.schema, card) || utf8(jcs(card)).length > 8192) return { results: [holder, { passed: false, text: 'The card isn’t written as its kind should be, or shows more than the name' }] }

  const issuer = card.issuer as string
  const name = kind.name.map((field) => subject[field]).join(' ')
  const [from, until] = [time(card.validFrom), time(card.validUntil)]
  const trusted = kind.issuers.includes(issuer)
  const results: Result[] = [
    holder,
    { passed: name === identity.name, text: name === identity.name ? 'The card shows this name' : `The card shows another name: ${name}` },
    { passed: from <= signedAt && signedAt < until, text: from <= signedAt && signedAt < until ? 'The card was in date when the file was signed' : 'The card wasn’t in date when the file was signed' },
  ]
  if (jcs(identity.provider) !== jcs(kind.provider)) results.push({ passed: false, text: 'The credential names somebody else than the card’s issuer as its source' })

  // Nothing is asked of an issuer that this page doesn't know: the file chose its address
  const didDocument = trusted && !isDidKey(issuer) ? await sources.didDocument(issuer) : undefined
  let proof: Passed
  if (isDidKey(issuer)) proof = await signedByKey(card, issuer)
  else if (didDocument) {
    const method = (card.proof as Record<string, string>).verificationMethod
    const contexts = await kind.contexts().catch(() => undefined)
    if (!method.startsWith(`${issuer}#`)) proof = false
    else if (contexts && Array.isArray(didDocument.assertionMethod) && didDocument.assertionMethod.includes(method)) proof = (await engine({ about: 'card', card, didDocument, contexts })) === true
  }
  results.push({ passed: proof, text: proof ? 'Its issuer signed it' : proof === false ? 'The card was changed, or its issuer didn’t sign it' : 'The signature on the card couldn’t be checked' })
  if (!trusted) results.push({ passed: undefined, text: 'The card is from an issuer this page doesn’t trust' })
  else results.push(await cardStatus(card, signedAt, didDocument, sources, engine))
  return { by: kind.provider.name, results }
}

/** By the certificate's profile. `undefined`: it has none. `false`: it is for a service, not a person. */
export function certifiedName({ commonNames, emptySubject, uris }: Pick<Chain, 'commonNames' | 'emptySubject' | 'uris'>): string | false | undefined {
  if (uris.some((uri) => /^https:/i.test(uri))) return false
  if (commonNames.length === 1) return commonNames[0]
  const dids = uris.filter((uri) => uri.startsWith('did:'))
  return emptySubject && dids.length === 1 ? dids[0] : undefined
}

async function checkCertificate(x5c: unknown, principal: string, identity: Obj, issuer: string, signedAt: number, sources: Sources, engine: EvidenceEngine): Promise<{ by?: string; results: Result[] }> {
  const chain = (await engine({ about: 'certificates', chain: x5c, crls: await sources.crls() })) as Chain | null
  if (!chain) return { results: [{ passed: false, text: 'The certificate can’t be read' }] }
  const mine = chain.key !== null && didOf(fromBase64(chain.key)) === principal
  const name = certifiedName(chain)
  const inDate = chain.certificates.every(({ notBefore, notAfter }) => notBefore * 1000 <= signedAt && signedAt <= notAfter * 1000)
  const results: Result[] = [
    { passed: mine, text: mine ? 'The certificate is for the key that gave the permission' : 'The certificate belongs to somebody else than whoever gave the permission' },
    name === undefined
      ? { passed: undefined, text: 'The certificate doesn’t say clearly who it is for' }
      : { passed: name === identity.name, text: name === false ? 'The certificate is for a service, not a person' : name === identity.name ? 'The certificate shows this name' : `The certificate shows another name: ${name}` },
    { passed: inDate, text: inDate ? 'The certificate was in date when the file was signed' : 'The certificate wasn’t in date when the file was signed' },
    { passed: chain.holds, text: chain.holds ? 'Its authority signed it' : 'The certificate wasn’t properly issued for signing documents' },
  ]
  if ((identity.provider as Obj).id !== originOf(issuer)) results.push({ passed: false, text: 'The credential names somebody else than the service as its source' })
  if (!chain.trusted) results.push({ passed: undefined, text: 'The certificate is from an authority this page doesn’t trust' })
  results.push(certificateStatus(chain, signedAt, sources.now()))
  return { by: chain.authority, results }
}

/**
 * What a file with a good permission says about the person who gave it. `credential` is the ICA credential as it was signed,
 * by a service the page trusts, and `signedAt` the time in its time stamp.
 */
export async function checkPerson({ credential, use, signedAt }: { credential: Obj; use: Use; signedAt: number }, sources: Sources, engine: EvidenceEngine): Promise<PersonResult> {
  const invalid = (text: string): PersonResult => ({ outcome: 'invalid', checks: [{ outcome: 'bad', text }] })
  const { disclosure, principal } = use.permission
  const issuer = credential.issuer as string
  const kind = !disclosure ? 'earlier' : disclosure.attribution === 'pseudonymous' ? disclosure.attribution : disclosure.evidenceType === 'card' ? 'card' : 'certificate'

  if (disclosure && disclosure.delegationService !== issuer) return invalid('The permission is for another service than the one that used it')
  if (!fits(credentialSchemas, kind, credential)) {
    return invalid(
      kind === 'pseudonymous'
        ? 'The person agreed to sign without being named, and the file says more than that'
        : kind === 'earlier'
        ? 'The file says more about the person than it may'
        : `The file doesn’t have exactly the ${kind} that the person agreed to publish, or says more about them`,
    )
  }
  const { verifiedIdentities: [identity] } = credential.credentialSubject as { verifiedIdentities: [Obj] }
  if (!disclosure) {
    return identity.name === undefined
      ? { outcome: 'not_named', checks: [] }
      : { outcome: 'asserted', checks: [{ outcome: 'warning', text: 'Only the service that handles the permission says that this is the person’s name. The file has no proof of it' }] }
  }
  if (disclosure.attribution === 'pseudonymous') {
    if ((identity.provider as Obj).id !== originOf(issuer)) return invalid('The credential names somebody else than the service as its source')
    return { outcome: 'not_named', checks: [{ outcome: 'ok', text: 'The person agreed to sign without being named' }] }
  }

  const { [disclosure.evidenceType]: evidence } = (credential.evidence as Obj[])[1]
  if ((await digestOf(evidence)) !== disclosure.evidenceDigest) return invalid(`The ${kind} isn’t the one the person agreed to publish`)
  const { by, results } = kind === 'card' ? await checkCard(evidence as Obj, principal, identity, signedAt, sources, engine) : await checkCertificate(evidence, principal, identity, issuer, signedAt, sources, engine)
  const has = (passed: Passed) => results.some((r) => r.passed === passed)
  return {
    outcome: has(false) ? 'invalid' : has(undefined) ? 'undetermined' : has('for now') ? 'provisional' : 'confirmed',
    by,
    checks: [
      { outcome: 'ok', text: `The person agreed to publish this ${kind}` },
      ...results.map(({ passed, text }) => ({ outcome: passed === false ? ('bad' as const) : passed === true ? ('ok' as const) : ('warning' as const), text })),
    ],
  }
}
