// Runs the real consent checks on the example files.
import { readFileSync } from 'node:fs'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import { getDisplayedFields } from 'c2pa-react-cawg-component'
import init, { check_consents, read_consents, verify } from './wasm/verifier.js'
import { createConsentChecker, gatherTrust, type ConsentEngine, type Answer, type ConsentTrust } from './consents'
import fixture from './fixtures/consent-trust.json'
import { createVerifier } from './verify'

const root = new URL('../', import.meta.url)
const read = (path: string) => new Uint8Array(readFileSync(new URL(path, root)))
const realRoot = new TextDecoder().decode(read('public/trust/utopia-cawg-identity-root-g1.pem'))
const context = JSON.parse(new TextDecoder().decode(read('public/trust/CitizenCard-v1.jsonld')))

const CARDS = [{ didDocument: fixture.cardIssuer, contexts: { 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld': context } }]
const NOTHING: ConsentTrust = { cardIssuers: [], records: {}, statusLists: {}, answers: [] }
const withRecord = (record: unknown, keys = [fixture.registryKey]): ConsentTrust => ({ ...NOTHING, cardIssuers: CARDS, statusLists: { [fixture.cardList.url]: fixture.cardList.good }, records: { [fixture.recordUrl]: { record, keys } } })

const engine =
  (cawgTrustPem: string): ConsentEngine =>
  async ({ bytes, format }, trust) =>
    check_consents(await read_consents(bytes, format, { cawgTrustPem }), { ...trust, cawgTrustPem })

const check = async (name: string, trust: ConsentTrust, cawgTrustPem = fixture.cawgTrustPem, change = (b: Uint8Array) => b) =>
  engine(cawgTrustPem)({ bytes: change(read(`examples/media/${name}`)), format: 'image/jpeg' }, trust)
const texts = (result: { checks: { text: string }[] }) => result.checks.map((c) => c.text).join('\n')

beforeAll(() => init({ module_or_path: read('src/wasm/verifier_bg.wasm') }))

describe('consents to be in a photo', () => {
  it('are valid when the signers and the registry are trusted, and the registry says they stand', async () => {
    const results = await check('consent-people.jpg', withRecord(fixture.active))
    expect(results.map((r) => [r.status, r.signer]), results.map(texts).join('\n\n')).toEqual([
      ['valid', 'Dana Receiver'],
      ['valid', 'Robin Receiver'],
    ])
  })

  it('show a withdrawal, only for the consent withdrawn', async () => {
    const results = await check('consent-people.jpg', withRecord(fixture.withdrawn))
    expect(results.map((r) => r.status)).toEqual(['valid', 'withdrawn'])
  })

  it.each([
    ['signed by another key', withRecord(fixture.active, ['did:key:z6MkocZWxxc5N3YUmjGKJye2pUj3A4VvurX1kmSZuttkH186'])],
    ['changed after signing', withRecord({ ...fixture.withdrawn, consents: fixture.active.consents })],
    ['missing', { ...NOTHING, cardIssuers: CARDS }],
  ])('are not confirmed by a record %s', async (_, trust) => {
    const results = await check('consent-people.jpg', trust)
    expect(results.map((r) => r.status)).toEqual(['unconfirmed', 'unconfirmed'])
    expect(texts(results[0])).toContain('Whether it was withdrawn can\'t be confirmed')
  })

  it.each([
    ['last', () => realRoot + fixture.cawgTrustPem],
    ['first', () => fixture.cawgTrustPem + realRoot],
  ])('are valid when the signer’s authority is one of several, %s', async (_, roots) => {
    const results = await check('consent-people.jpg', withRecord(fixture.active), roots())
    expect(results.map((r) => r.status)).toEqual(['valid', 'valid'])
  })

  it('name nobody as confirmed when their certificate or card is not trusted', async () => {
    const results = await check('consent-people.jpg', { ...withRecord(fixture.active), cardIssuers: [] }, realRoot)
    expect(results.map((r) => [r.status, r.signer, r.claimedSigner])).toEqual([
      ['unconfirmed', null, 'Dana Receiver'],
      ['unconfirmed', null, null],
    ])
    expect(texts(results[0])).toContain('isn\'t from an authority this page trusts')
  })

  it('do not hold for a photo that was changed', async () => {
    const results = await check('consent-people.jpg', withRecord(fixture.active), undefined, (b) => {
      const changed = b.slice()
      changed[changed.length - 500] ^= 1
      return changed
    })
    expect(results.map((r) => r.status)).toEqual(['invalid', 'invalid'])
  })
})

describe('an identity card', () => {
  const robin = async (statusLists: Record<string, unknown>) => (await check('consent-people.jpg', { ...withRecord(fixture.active), statusLists }))[1]
  const { url, good, revoked, outOfDate } = fixture.cardList

  it('that is not revoked is confirmed', async () => {
    const result = await robin({ [url]: good })
    expect([result.status, result.signer]).toEqual(['valid', 'Robin Receiver'])
    expect(texts(result)).toContain('Their identity card isn\'t revoked')
  })

  it('that is revoked leaves the consent open: it may have been good when they signed', async () => {
    const result = await robin({ [url]: revoked })
    expect(result.status).toBe('unconfirmed')
    expect(texts(result)).toContain('Their identity card has been revoked')
  })

  it.each([
    ['missing', {}, 'didn\'t answer'],
    ['out of date', { [url]: outOfDate }, 'out of date'],
    // A revoked card's holder would like the old list back.
    ['altered', { [url]: { ...revoked, credentialSubject: good.credentialSubject } }, 'isn\'t signed by the card\'s issuer'],
    ['signed by another', { [url]: fixture.guild.good }, 'isn\'t signed by the card\'s issuer'],
  ])('is not confirmed by a list that is %s', async (_, lists, reason) => {
    const result = await robin(lists)
    expect(result.status).toBe('unconfirmed')
    expect(texts(result)).toContain(reason)
  })
})

describe('a consent under a guild’s rules', () => {
  const { guild } = fixture
  const said = (action: 'issue' | 'publish-status', authorized: boolean): Answer => ({
    entity: action === 'issue' ? guild.issuer : guild.publisher,
    authority: guild.authority,
    action,
    resource: guild.type,
    ...(action === 'issue' && { time: guild.validFrom }),
    authorized,
  })
  const YES = [said('issue', true), said('publish-status', true)]
  const run = async (list: unknown, answers: Answer[]) => {
    const [result] = await check('consent-guild.jpg', { ...NOTHING, statusLists: list ? { [guild.listUrl]: list } : {}, answers })
    return result
  }

  it('is valid when the registry and the status list say so', async () => {
    const result = await run(guild.good, YES)
    expect([result.status, result.signer], texts(result)).toEqual(['valid', 'Dana Receiver'])
    expect(texts(result)).toContain('It hasn\'t been withdrawn, according to its status list')
  })

  it('shows a withdrawal', async () => {
    const result = await run(guild.revoked, YES)
    expect(result.status).toBe('withdrawn')
    expect(texts(result)).toContain('It was withdrawn, according to its status list')
  })

  it('is not valid if whoever asked was not allowed to', async () => {
    expect((await run(guild.good, [said('issue', false), said('publish-status', true)])).status).toBe('invalid')
  })

  it.each([
    ['no list', undefined, YES, 'didn\'t answer'],
    ['an altered list', { ...guild.revoked, credentialSubject: guild.good.credentialSubject }, YES, 'isn\'t signed by its publisher'],
    ['a list whose publisher is refused', guild.good, [YES[0], said('publish-status', false)], 'doesn\'t let its publisher'],
    ['a list whose publisher nobody vouches for', guild.good, [YES[0]], 'says who may publish it'],
    ['another list', fixture.cardList.good, YES, 'isn\'t signed by its publisher'],
  ])('is not confirmed with %s', async (_, list, answers, reason) => {
    const result = await run(list, answers)
    expect(result.status).toBe('unconfirmed')
    expect(texts(result)).toContain(reason)
  })
})

describe('a license for one’s own photo', () => {
  it('is valid, and can’t be withdrawn', async () => {
    const [result] = await check('consent-license.jpg', NOTHING)
    expect([result.status, result.signer], texts(result)).toEqual(['valid', 'Sam Sender'])
    expect(texts(result)).toContain('It can\'t be withdrawn')
  })

  it.each([
    ['consent-altered.jpg', 'it was changed, or never signed'],
    ['consent-other-photo.jpg', 'It was given for other content than this file'],
  ])('%s is not valid', async (name, reason) => {
    const [result] = await check(name, NOTHING)
    expect(result.status).toBe('invalid')
    expect(texts(result)).toContain(reason)
  })
})

describe('what is fetched', () => {
  const subject = (id: string) => ({ credentialSubject: { consentRecord: { id } } })

  it('comes only from registries and card issuers the page trusts', async () => {
    const get = vi.fn(async () => ({}))
    const trust = await gatherTrust(
      [
        subject('https://evil.example/m/1'),
        subject('https://consent.utopia-world.dev.evil.example/m/1'),
        subject('not a url'),
        { proof: [{ signerIdentity: { credential: { issuer: 'did:web:evil.example' } } }] },
        { governanceFramework: { id: 'did:web:evil.example' }, credentialStatus: { statusListCredential: fixture.guild.listUrl } },
        { credentialStatus: { statusListCredential: fixture.guild.listUrl } },
      ],
      get,
    )
    expect(get).not.toHaveBeenCalled()
    expect(trust).toEqual(NOTHING)
  })

  it('uses the keys in the registry’s own DID document', async () => {
    const url = 'https://consent.utopia-world.dev/m/1'
    const did = 'did:web:consent.utopia-world.dev'
    const document = {
      id: did,
      verificationMethod: [{ id: `${did}#key-1`, publicKeyMultibase: 'zGood' }, { id: `${did}#other`, publicKeyMultibase: 'zNot' }],
      assertionMethod: [`${did}#key-1`],
    }
    const get = async (asked: string) => (asked === url ? { id: url } : document)
    expect((await gatherTrust([subject(url)], get)).records).toEqual({ [url]: { record: { id: url }, keys: ['did:key:zGood'] } })
  })

  const governed = (statusListCredential: string) => ({
    issuer: 'did:key:zIssuer',
    type: ['VerifiableCredential', 'CawgConsentCredential', 'Guild'],
    validFrom: '2026-12-01T10:00:00Z',
    governanceFramework: { id: fixture.guild.authority },
    credentialStatus: { statusListCredential },
  })

  it('asks the framework’s registry about the issuer then, and the list’s publisher now', async () => {
    const get = vi.fn(async (_url: string, body?: unknown) => (body ? { ...(body as object), authorized: true } : { issuer: 'did:key:zPublisher' }))
    const trust = await gatherTrust([governed(fixture.guild.listUrl), governed(fixture.guild.listUrl)], get)
    expect(get.mock.calls.map(([url]) => url).sort()).toEqual([
      '/status-lists/guild/status/1',
      '/trust-registry/guild/authorization',
      '/trust-registry/guild/authorization',
    ])
    const about = { authority: fixture.guild.authority, resource: 'Guild', authorized: true }
    expect(trust.statusLists).toEqual({ [fixture.guild.listUrl]: { issuer: 'did:key:zPublisher' } })
    expect(trust.answers).toEqual([
      { ...about, entity: 'did:key:zIssuer', action: 'issue', time: '2026-12-01T10:00:00Z' },
      { ...about, entity: 'did:key:zPublisher', action: 'publish-status' },
    ])
  })

  it.each(['https://evil.example/status/1', 'https://consent.cognitive-proof.com/api/me', 'https://consent.cognitive-proof.com/status/1?x=1'])(
    'does not read a status list at %s',
    async (url) => {
      const get = vi.fn(async (_url: string, body?: unknown) => ({ ...(body as object), authorized: true }))
      expect((await gatherTrust([governed(url)], get)).statusLists).toEqual({})
      expect(get).toHaveBeenCalledTimes(1)
    },
  )

  it('ignores an answer to another question', async () => {
    const get = async () => ({ entity_id: 'did:key:zOther', authorized: true })
    expect((await gatherTrust([governed(fixture.guild.listUrl)], get)).answers).toEqual([])
  })

  it('may fail without stopping the check', async () => {
    const get = async () => Promise.reject(new Error('offline'))
    expect(await gatherTrust([subject('https://consent.utopia-world.dev/m/1')], get)).toEqual(NOTHING)
  })
})

describe('in the verifier', () => {
  const run = async (name: string, consentEngine: ConsentEngine, trust = NOTHING) => {
    const verifier = createVerifier(
      ({ bytes, format }) => verify(bytes, format, {}),
      { manifest: async () => undefined, original: async () => undefined, byExcerpt: async () => [] },
      createConsentChecker(consentEngine, async () => trust),
    )
    const [result] = await verifier({ kind: 'media', file: new File([read(`examples/media/${name}`)], name, { type: 'image/jpeg' }) })
    return { result, fields: getDisplayedFields(result.outcome!)[0].cawg.filter((f) => f.label.startsWith('Consent')).map((f) => f.value) }
  }

  it('the results are in the verdict and the text boxes', async () => {
    const { result, fields } = await run('consent-people.jpg', engine(fixture.cawgTrustPem), withRecord(fixture.withdrawn))
    expect(result.detail).toContain('It holds 2 consents: 1 valid, 1 withdrawn.')
    expect(fields[0]).toContain('Result: Valid consent')
    expect(fields[1]).toContain('Result: Consent withdrawn')
  })

  it('a consent that is not valid turns the verdict bad', async () => {
    const { result } = await run('consent-altered.jpg', engine(realRoot))
    expect(result.tone).toBe('bad')
    expect(result.detail).toContain('1 not valid')
  })

  it('a check that crashes is not taken for a result', async () => {
    vi.spyOn(console, 'error').mockImplementationOnce(() => {})
    const { fields } = await run('consent-license.jpg', async () => Promise.reject(new Error('crashed')))
    expect(fields[0]).toContain('Result: Not fully confirmed')
    expect(fields[0]).toContain('It could not be checked')
  })
})
