// Runs the real engine on files the example agent signed for Alice (utopia-delegate, scripts/verifier-files.ts).
import { readFileSync } from 'node:fs'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { getDisplayedFields } from 'c2pa-react-cawg-component'
import { decode, encode } from 'cborg'
import init, { read_consents, verify, verify_detached } from './wasm/verifier.js'
import { AGGREGATORS, createDelegationChecker, tokenTime } from './delegations'
import type { Lookup } from './lookup'
import { checkPerson, type PersonResult } from './person'
import { sources } from './sources'
import { createVerifier } from './verify'

const root = new URL('../', import.meta.url)
const read = (path: string) => new Uint8Array(readFileSync(new URL(path, root)))
const trustPem = new TextDecoder().decode(read('public/trust/c2pa-trust-list.pem'))
const photo = read('src/fixtures/delegation.jpg')
const did = JSON.parse(new TextDecoder().decode(read('src/fixtures/delegation-did.json')))
const lookup: Lookup = { manifest: async () => undefined, original: async () => undefined, byExcerpt: async () => [] }

type Change = (assertion: any) => void
const person = (signed: Parameters<typeof checkPerson>[0]) => checkPerson(signed, sources, async () => expect.fail('there is no evidence to ask about'))
/** What the page does. `document` is the service's DID document; `change` alters what the checker reads, but not the engine. */
async function check({ bytes = photo, document = did, trusted = AGGREGATORS, change, found }: { bytes?: Uint8Array; document?: unknown; trusted?: string[]; change?: Change; found?: PersonResult } = {}) {
  vi.stubGlobal('fetch', async (request: Request) => {
    expect(request.url).toBe('https://delegate.utopia-world.dev/.well-known/did.json')
    if (!document) throw new TypeError('Failed to fetch')
    return Object.defineProperty(Response.json(document), 'url', { value: request.url })
  })
  const options = { trustPem, trustedCawgIssuers: trusted }
  const run = createVerifier(
    ({ bytes, format, manifest }) => (manifest ? verify_detached(manifest, bytes, format, options) : verify(bytes, format, options)),
    lookup,
    undefined,
    createDelegationChecker(async (file) => {
      const [summary, detailed] = await read_consents(file.bytes, file.format, options)
      const report = JSON.parse(detailed)
      change?.(report.manifests[report.active_manifest].assertion_store['cawg.identity'])
      return [summary, JSON.stringify(report)]
    }, found ? async () => found : person),
  )
  const [result] = await run({ kind: 'media', file: new File([bytes as BlobPart], 'photo.jpg', { type: 'image/jpeg' }) })
  const [{ cawg }] = getDisplayedFields(result.outcome!)
  const value = (name: string) => cawg.find(({ label }) => label === name)?.value ?? ''
  return { ...result, shown: value('Signed by an agent'), named: value('Name') }
}
/** Rewrites the credential, or its time stamp, inside the signature. */
const inside = (edit: (credential: any, unprotected: Map<any, any>) => void): Change => (assertion) => {
  const cose = decode(new Uint8Array(Buffer.from(assertion.signature, 'base64')).slice(1), { useMaps: true })
  const credential = JSON.parse(new TextDecoder().decode(cose[2]))
  edit(credential, cose[1])
  cose[2] = new TextEncoder().encode(JSON.stringify(credential))
  assertion.signature = Buffer.concat([Buffer.from([0xd2]), encode(cose)]).toString('base64')
}
const tokenOf = (unprotected: Map<any, any>) => unprotected.get('sigTst2').get('tstTokens')[0]
/** The same token, `days` later. */
const later = (days: number) =>
  inside((_, unprotected) => {
    const token: Uint8Array = Uint8Array.from(tokenOf(unprotected).get('val'))
    const text = (ms: number) => new Date(ms).toISOString().replace(/[-:T]|\.\d+/g, '')
    const at = Buffer.from(token).indexOf(text(tokenTime(token)))
    token.set(new TextEncoder().encode(text(tokenTime(token) + days * 86_400_000)), at)
    tokenOf(unprotected).set('val', token)
  })

beforeAll(() => init({ module_or_path: read('src/wasm/verifier_bg.wasm') }))
afterEach(() => vi.unstubAllGlobals())

describe('a file an agent signed for Alice', () => {
  it('shows both, and a valid permission', async () => {
    const { heading, detail, tone, shown, named } = await check()
    expect(heading).toBe('Unchanged, but the signer isn’t trusted')
    expect(tone).toBe('warning')
    expect(detail).toContain('Example Editing Agent, an agent, signed for Alice Example, with a valid permission.')
    expect(shown).toMatch(/^Example Editing Agent \(AI agent\)\n/)
    expect(shown).toContain('Result: Valid permission')
    expect(shown).toContain('signed this file as editor')
    // The permission is from before people could agree to publish a proof of their name
    expect(named).toBe('Alice Example\nName stated by the service only')
    expect(detail).toContain('Only the service that handles the permission states the name.')
    expect(shown).toContain('The file has no proof of it')
  })

  const found = (outcome: PersonResult['outcome'], text = 'a reason'): PersonResult => ({ outcome, by: 'Utopia Citizenship Office', checks: [{ outcome: 'ok', text }] })
  it.each([
    ['confirmed', 'Name confirmed', 'Utopia Citizenship Office confirms the name.'],
    ['provisional', 'Name provisionally confirmed', 'confirms the name for now'],
    ['undetermined', 'Name not confirmed', 'could not be confirmed'],
  ] as const)('says beside the name when it is %s', async (outcome, label, sentence) => {
    const { named, detail, shown } = await check({ found: found(outcome) })
    expect(named).toBe(`Alice Example\n${label}`)
    expect(detail).toContain(sentence)
    expect(shown).toContain('a reason')
  })
  it('is not valid when the proof of the name is not', async () => {
    const { tone, detail, shown } = await check({ found: found('invalid', 'The card shows another name') })
    expect(tone).toBe('bad')
    expect(shown).toContain('Result: Not valid')
    expect(shown).toContain('The card shows another name')
    expect(detail).toContain('not valid')
  })
  it('is not valid when the file says more about the person than it may', async () => {
    const { shown } = await check({ change: inside((c) => (c.credentialSubject.verifiedIdentities[0].uri = 'https://social.example/alice')) })
    expect(shown).toContain('says more about the person than it may')
  })

  it('is not confirmed when the service isn’t trusted', async () => {
    const { detail, shown } = await check({ trusted: [] })
    expect(detail).toContain('An agent signed for Alice Example, but its permission could not be confirmed.')
    expect(shown).toContain('isn’t one this page trusts')
  })

  it('is not called invalid because the service can’t be reached', async () => {
    const { heading, tone, shown } = await check({ document: null })
    expect(heading).toBe('Unchanged, but an identity couldn’t be checked')
    expect(tone).toBe('warning')
    expect(shown).toContain('Result: Not confirmed')
    expect(shown).toContain('couldn’t be reached')
  })

  it('is not valid when the credential is signed with another key', async () => {
    const other = structuredClone(did)
    other.assertionMethod[0].publicKeyJwk.x = '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'
    const { tone, shown } = await check({ document: other })
    expect(tone).toBe('bad')
    expect(shown).toContain('cawg.ica.signature_mismatch')
  })

  it('is not valid when the picture was changed', async () => {
    const bytes = Uint8Array.from(photo)
    bytes[bytes.length - 100] ^= 1
    const { heading, shown } = await check({ bytes })
    expect(heading).toBe('Changed or tampered with')
    expect(shown).toContain('Result: Not valid')
  })
})

it('says so when whoever gave the permission isn’t named', async () => {
  // As the engine reports it: it doesn't ask for a name in an identity of a type it doesn't know
  const run = createDelegationChecker(async (file) => read_consents(file.bytes, file.format, {}) as Promise<string[]>, person)
  const [summary] = await read_consents(photo, 'image/jpeg', {})
  const store = JSON.parse(summary)
  const identity = store.manifests[store.active_manifest].assertions.find((a: any) => a.label === 'cawg.identity')
  delete identity.data.verifiedIdentities[0].name
  const [result] = await run({ store } as any, { bytes: photo, format: 'image/jpeg' })
  expect(result.name).toBe('someone who isn’t named')
})

// The service refuses to issue these. The page must not take its word for that.
describe('a bad permission in a credential the engine accepts', () => {
  const invocation = (credential: any) => credential.evidence[0].invocation
  it.each<[string, Change, string]>([
    ['for another file', (a) => (a.signer_payload.referenced_assertions[1].hash = 'G5hfJwYeWTlflxOhmfCO9xDAK52aKQ+YbKNhRZeq92c='), 'for another file'],
    ['from somebody else', inside((c) => (c.credentialSubject.id = 'did:key:z6MkocZWxxc5N3YUmjGKJye2pUj3A4VvurX1kmSZuttkH186')), 'from somebody else'],
    ['with a longer time', inside((c) => (invocation(c).proof.capability.expires = '2027-06-01T00:00:00Z')), 'changed or signed with the wrong key'],
    ['with another agent’s name', inside((c) => (invocation(c).proof.capability.caveat[0].delegateName = 'Trusted Agent')), 'changed or signed with the wrong key'],
    ['used after it ended', later(4), 'outside the time'],
    ['given twice', inside((c) => c.evidence.push(c.evidence[0])), 'isn’t written as it should be'],
    ['missing its invocation', inside((c) => delete c.evidence[0].invocation), 'isn’t written as it should be'],
  ])('%s is not valid', async (_, change, reason) => {
    const { tone, detail, shown } = await check({ change })
    expect(shown).toContain('Result: Not valid')
    expect(shown).toContain(reason)
    expect(tone).toBe('bad')
    expect(detail).toContain('the permission or what the file says about the person is not valid')
  })

  it.each<[string, Change]>([
    ['there is no time stamp', inside((_, unprotected) => unprotected.delete('sigTst2'))],
    ['the time stamp can’t be read', inside((_, unprotected) => tokenOf(unprotected).set('val', new Uint8Array([0x30, 0x82, 0xff])))],
    ['another host may revoke it', inside((c) => (c.issuer = 'did:web:elsewhere.example'))],
    ['the signature can’t be read', (a) => (a.signature = 'AAAA')],
  ])('is not confirmed when %s', async (_, change) => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    expect((await check({ change })).shown).toContain('Result: Not confirmed')
  })
})

it('reads the same from a manifest kept apart from its file', async () => {
  vi.stubGlobal('fetch', async (request: Request) => Object.defineProperty(Response.json(did), 'url', { value: request.url }))
  const [, embedded] = await read_consents(photo, 'image/jpeg', {})
  expect(JSON.parse(embedded).active_manifest).toMatch(/^urn:c2pa:/)
  // The JUMBF store, put together from the JPEG's APP11 segments
  const parts: Uint8Array[] = []
  for (let at = 2; photo[at] === 0xff && photo[at + 1] !== 0xda; at += 2 + photo[at + 2] * 256 + photo[at + 3]) {
    if (photo[at + 1] === 0xeb) parts.push(photo.slice(at + (parts.length ? 20 : 12), at + 2 + photo[at + 2] * 256 + photo[at + 3]))
  }
  const [, apart] = await read_consents(new Uint8Array(Buffer.concat(parts)), 'application/c2pa', {})
  const identity = (text: string) => JSON.parse(text).manifests[JSON.parse(text).active_manifest].assertion_store['cawg.identity']
  expect(identity(apart)).toEqual(identity(embedded))
})
