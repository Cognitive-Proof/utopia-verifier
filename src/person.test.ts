// The profile's own examples (did-com-o-tron, docs/protocols/revision-3-vectors/card-evidence.json) through the real engine:
// each is an ICA credential with the outcome that a verifier has to report.
import { readFileSync } from 'node:fs'
import { beforeAll, describe, expect, it } from 'vitest'
import { checkEvidence, DelegationError } from '../../utopia-delegate/src/zcap/profile'
import vectors from './fixtures/card-evidence.json'
import date from './fixtures/revocation-date.json'
import { certifiedName, checkPerson, type EvidenceEngine, type Obj, type Sources } from './person'
import init, { check_evidence } from './wasm/verifier.js'

const read = (path: string) => readFileSync(new URL(path, import.meta.url))
const CITIZENS = 'did:web:citizens.example'
const CONTEXT = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
const NAME_CARD = vectors.trusted.cards.find(({ type }) => type === 'NameCard')!.issuer
const pem = `-----BEGIN CERTIFICATE-----\n${vectors.trusted.root.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`
const signedAt = Date.parse(vectors.signed_at)

/** The key of this issuer is gone, so its list can't be signed. The examples say what it would say. */
const CITIZEN_LIST = { id: 'https://citizens.example/status/1' }
const engine =
  (roots = pem): EvidenceEngine =>
  async (question) => {
    if (question.about === 'statusList' && (question.document as Obj).id === CITIZEN_LIST.id) return true
    return JSON.parse(check_evidence(JSON.stringify(question.about === 'certificates' ? { ...question, roots } : question)))
  }

type Later = { checked_at: string; status_list: unknown; revocation_date: unknown; crl: string }
type Case = { case: string; outcome: string; later?: Partial<Later>; credential: any }
const cases = vectors.cases as unknown as Case[]
const named = (title: string) => structuredClone(cases.find((c) => c.case === title)!)

function sourcesFor(later: Partial<Later> = {}): Sources {
  const now = { ...vectors.later, ...later } as Later
  const had = (value: unknown) => (value === 'unavailable' ? undefined : (value as Obj | null))
  return {
    cards: {
      CitizenCardCredential: {
        schema: 'citizenCard',
        name: ['given_name', 'family_name'],
        provider: { id: 'https://citizens.utopia-world.dev', name: 'Utopia Citizenship Office' },
        issuers: [CITIZENS],
        contexts: async () => ({ [CONTEXT]: JSON.parse(String(read('../public/trust/CitizenCard-v1.jsonld'))) }),
      },
      NameCard: { schema: 'nameCard', name: ['name'], provider: { id: 'https://cards.example', name: 'Example Card Office' }, issuers: [NAME_CARD], contexts: async () => ({}) },
    },
    didDocument: async (did) => vectors.did_documents.find(({ id }) => id === did),
    list: async (url) => {
      if (url === CITIZEN_LIST.id) {
        const from = new Date(Date.parse(now.checked_at) - 10_000).toISOString()
        const until = new Date(Date.parse(now.checked_at) + 3_600_000).toISOString()
        const { credentialSubject } = vectors.later.status_list
        return { ...CITIZEN_LIST, type: ['VerifiableCredential', 'BitstringStatusListCredential'], issuer: CITIZENS, validFrom: from, validUntil: until, credentialSubject, proof: { created: from } }
      }
      if (url.startsWith(CITIZEN_LIST.id)) return null
      return had(url.includes('/dates/') ? now.revocation_date : now.status_list)
    },
    crls: async () => [now.crl],
    now: () => Date.parse(now.checked_at),
  }
}

/** What src/delegations.ts does, for a credential whose signature, issuer and time stamp are taken as checked. */
async function outcome({ credential, later }: Pick<Case, 'credential' | 'later'>, sources = sourcesFor(later), roots?: string) {
  try {
    const { c2paAsset, id } = credential.credentialSubject
    const use = await checkEvidence(credential.evidence[0].invocation, { payload: c2paAsset, subject: id, signedAt }, { disclosure: true })
    return await checkPerson({ credential, use, signedAt }, sources, engine(roots))
  } catch (error) {
    if (!(error instanceof DelegationError)) throw error
    return { outcome: 'invalid', checks: [{ outcome: 'bad', text: error.message }] }
  }
}
const text = ({ checks }: { checks: { text: string }[] }) => checks.map((c) => c.text).join('\n')

beforeAll(() => init({ module_or_path: new Uint8Array(read('./wasm/verifier_bg.wasm')) }))

describe('the examples of the profile', () => {
  // The examples are for one service, which stands in here for Utopia's
  it('are all here', () => expect(cases).toHaveLength(70))
  const names: Record<string, string> = { provisionally_confirmed: 'provisional' }
  it.each(cases.map((c) => [c.case, names[c.outcome] ?? c.outcome, c] as const))('%s: %s', async (_, expected, example) => {
    const result = await outcome(example)
    expect(result.outcome, text(result)).toBe(expected)
  })

  it.each([
    ['another name than the card\'s', 'shows another name'],
    ['the card of somebody else', 'belongs to somebody else'],
    ['the card ended before signing', 'wasn’t in date'],
    ['the card says more than the name', 'shows more than the name'],
    ['the card\'s proof doesn\'t match', 'didn’t sign it'],
    ['the card was revoked before signing', 'before the file was signed'],
    ['another good card of the same person, not the approved one', 'isn’t the one the person agreed to publish'],
    ['the card was left out', 'exactly the card that the person agreed to publish'],
    ['issued by another service on the same host', 'for another service'],
    ['only a delta CRL', 'only a part'],
    ['the latest CRL is not current any more', 'out of date'],
    ['the card is revoked, without a date', 'doesn’t publish since when'],
    ['the card is revoked, and its date can\'t be fetched', 'the date couldn’t be read'],
    ['the card is revoked, and the date is another card\'s', 'isn’t signed by its issuer for this card'],
    ['the revocation date is by somebody else', 'isn’t signed by its issuer'],
    ['the certificate of a service, not a person', 'for a service, not a person'],
    ['a list dated after signing that was made before it', 'from before the file was signed'],
    ['revoked in a list from before signing, with a date after signing', 'already has the card as revoked'],
    ['revoked in a CRL from before signing, with a date after signing', 'already has the certificate as revoked'],
    ['the CRL can\'t be fetched', 'couldn’t be read'],
    ['a certificate for email only', 'for signing documents'],
    ['another provider than the card\'s', 'somebody else than the card’s issuer'],
  ])('%s: for that reason alone', async (title, reason) => {
    const result = await outcome(named(title))
    expect(result.checks.filter((c) => c.outcome !== 'ok').map((c) => c.text).join()).toContain(reason)
    expect(result.checks.filter((c) => c.outcome !== 'ok')).toHaveLength(1)
  })
})

it('confirms nothing for good by a list that doesn’t say when it was made', async () => {
  const sources = sourcesFor()
  const list = async (url: string) => ({ ...(await sources.list(url))!, proof: {} })
  const result = await outcome(named('a Citizen Card'), { ...sources, list })
  expect(result.outcome).toBe('provisional')
  expect(text(result)).toContain('doesn’t say when it was made')
})

describe('a real Citizen Card', () => {
  const resign = (value: string) => (value.endsWith('A') ? `${value.slice(0, -1)}B` : `${value.slice(0, -1)}A`)
  it('is refused with a changed proof', async () => {
    const card = named('a Citizen Card').credential.evidence[1].card
    const ask = (changed: unknown) => engine()({ about: 'card', card: changed, didDocument: vectors.did_documents[0], contexts: { [CONTEXT]: JSON.parse(String(read('../public/trust/CitizenCard-v1.jsonld'))) } })
    expect(await ask(card)).toBe(true)
    expect(await ask({ ...card, credentialSubject: { ...card.credentialSubject, family_name: 'Else' } })).toBe(false)
    expect(await ask({ ...card, validUntil: '2040-01-01T00:00:00Z' })).toBe(false)
    expect(await ask({ ...card, proof: { ...card.proof, proofValue: resign(card.proof.proofValue) } })).toBe(false)
  })

  it('is not confirmed when the issuer’s key or the card’s context can’t be had', async () => {
    const sources = sourcesFor()
    expect((await outcome(named('a Citizen Card'), { ...sources, didDocument: async () => undefined })).outcome).toBe('undetermined')
    const cards = { CitizenCardCredential: { ...sources.cards.CitizenCardCredential, contexts: async () => Promise.reject(new Error('offline')) } }
    expect((await outcome(named('a Citizen Card'), { ...sources, cards })).outcome).toBe('undetermined')
  })

  it('makes the page ask nothing of an issuer it doesn’t trust', async () => {
    const asked: string[] = []
    const sources = sourcesFor()
    const note = (what: string) => (asked.push(what), Promise.resolve(undefined))
    const cards = { CitizenCardCredential: { ...sources.cards.CitizenCardCredential, issuers: ['did:web:other.example'] } }
    expect((await outcome(named('a Citizen Card'), { ...sources, cards, didDocument: note, list: note })).outcome).toBe('undetermined')
    expect(asked).toEqual([])
  })

  it('is not confirmed when this page doesn’t know its kind', async () => {
    expect((await outcome(named('a Citizen Card'), { ...sourcesFor(), cards: {} })).outcome).toBe('undetermined')
  })
})

// Signed as Utopia's offices sign, with a key made for it (scripts/revocation-date.mjs)
describe('a date of revocation signed with ecdsa-rdfc-2019', () => {
  const ask = (document: unknown, didDocument: unknown = date.didDocument) => engine()({ about: 'revocationDate', document, didDocument })
  it('holds', async () => expect(await ask(date.document)).toBe(true))
  it.each<[string, (d: any) => void]>([
    ['another date', (d) => (d.credentialSubject.revokedAt = '2026-01-01T00:00:00Z')],
    ['another card', (d) => (d.credentialSubject.statusListIndex = '6')],
    ['another time of the theft', (d) => (d.credentialSubject.compromisedSince = '2026-01-01T00:00:00Z')],
    ['nothing about the theft', (d) => delete d.credentialSubject.keyCompromised],
    ['a context that gives the fields another meaning', (d) => d['@context'].push({ revokedAt: 'https://example.com/other' })],
  ])('doesn’t with %s', async (_, change) => {
    const changed = structuredClone(date.document)
    change(changed)
    expect(await ask(changed)).toBe(false)
  })
  it('doesn’t for a key the issuer doesn’t list', async () => expect(await ask(date.document, { ...date.didDocument, assertionMethod: [] })).toBe(false))
})

describe('a certificate', () => {
  it('isn’t confirmed from an authority the page doesn’t trust', async () => {
    const result = await outcome(named('a certificate'), undefined, '')
    expect(result.outcome).toBe('undetermined')
    expect(text(result)).toContain('from an authority this page doesn’t trust')
  })
  it('isn’t confirmed without a revocation list', async () => {
    const sources = sourcesFor()
    expect((await outcome(named('a certificate'), { ...sources, crls: async () => [] })).outcome).toBe('undetermined')
    // Such as a page that the authority's site answers with
    expect((await outcome(named('a certificate'), { ...sources, crls: async () => [btoa('<!doctype html>')] })).outcome).toBe('undetermined')
  })
  it('names nobody when it has no clear name', () => {
    expect(certifiedName({ commonNames: [], emptySubject: false, uris: ['did:web:a.example'] })).toBeUndefined()
    expect(certifiedName({ commonNames: [], emptySubject: true, uris: ['did:web:a.example', 'did:web:b.example'] })).toBeUndefined()
  })
})

it('asks for the date of a revoked card, and only then', async () => {
  const asked = async (title: string) => {
    const made = named(title)
    const sources = sourcesFor(made.later)
    const urls: string[] = []
    expect((await outcome(made, { ...sources, list: (url) => (urls.push(url), sources.list(url)) })).outcome).toBe('confirmed')
    return urls
  }
  expect(await asked('a name card')).toEqual(['https://cards.example/status/1'])
  expect(await asked('the card was revoked after signing')).toEqual(['https://cards.example/status/1', 'https://cards.example/status/1/dates/5'])
})
