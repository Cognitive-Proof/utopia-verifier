import { readFileSync } from 'node:fs'
import { X509Certificate } from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { fetchTrustList, readTrustList, SIGNER, verifyWithLists } from './trustlist'
import type { Report } from './report'
import { verdict } from './report'

// As published on 24 December 2026.
const published = (file: string) => readFileSync(new URL(`./fixtures/${file}`, import.meta.url), 'utf8').trim()
const real = published('UTOPIA-CAWG-IDENTITY-TRUST-LIST.jws')
const signers = published('UTOPIA-C2PA-TRUST-LIST.jws')
const NOW = Date.parse('2026-12-31T12:00:00Z')
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const decode = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString())

it('pins the key and dates of the signer’s certificate', () => {
  const pinned = new X509Certificate(readFileSync(new URL('./list-signer.pem', import.meta.url)))
  expect(SIGNER.key).toBe(pinned.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'))
  expect([SIGNER.from, SIGNER.until]).toEqual([Date.parse(pinned.validFrom), Date.parse(pinned.validTo)])
})

it('gives the authorities on the published lists', async () => {
  const people = await readTrustList(real, 'cawg', NOW)
  expect(new X509Certificate(people.pem).subject).toContain('CN=Utopia CAWG Identity Root CA G1')
  const services = await readTrustList(signers, 'c2pa', NOW)
  expect(new X509Certificate(services.pem).subject).toContain('CN=Utopia C2PA Root CA G1')
})

it('refuses either list in the other’s place', async () => {
  await expect(readTrustList(real, 'c2pa', NOW)).rejects.toThrow('another trust list')
  await expect(readTrustList(signers, 'cawg', NOW)).rejects.toThrow('another trust list')
})

describe('is refused', () => {
  const [header, payload, signature] = real.split('.')
  const changed = decode(payload)
  changed.LoTE.TrustedEntitiesList = []

  it.each([
    ['when changed', [header, encode(changed), signature].join('.'), NOW, 'doesn’t verify'],
    ['when out of date', real, Date.parse('2027-07-01T00:00:00Z'), 'out of date'],
    ['with another algorithm', [encode({ ...decode(header), alg: 'none' }), payload, ''].join('.'), NOW, 'unknown way'],
    ['with another certificate', [encode({ ...decode(header), x5c: ['AAAA'] }), payload, signature].join('.'), NOW, 'another signer'],
    ['when it is not a list', '<html>', NOW, 'not a signed list'],
  ])('%s', async (_, jws, now, reason) => {
    await expect(readTrustList(jws, 'cawg', now)).rejects.toThrow(reason)
  })

  it('when older than one seen before', async () => {
    await expect(readTrustList(real, 'cawg', NOW, 2)).rejects.toThrow('an old one')
  })
})

/** Lists signed by a key made here, to try what the published one doesn't show. */
describe('a list from its signer', () => {
  const sign = async (change: (list: ReturnType<typeof decode>) => void) => {
    const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])
    const key = Buffer.from(await crypto.subtle.exportKey('spki', publicKey)).toString('base64')
    const [header, payload] = real.split('.')
    const list = decode(payload)
    change(list.LoTE)
    const input = `${header}.${encode(list)}`
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, privateKey, Buffer.from(input))
    return readTrustList(`${input}.${Buffer.from(signature).toString('base64url')}`, 'cawg', NOW, 1, { ...SIGNER, key })
  }

  it('leaves out an authority no longer trusted', async () => {
    const { pem } = await sign((lote) => {
      lote.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation.ServiceStatus = 'http://c2pa.org/conformance/trust-list/untrusted'
    })
    expect(pem).toBe('')
  })

  it('is refused if it is another of its lists', async () => {
    await expect(sign((lote) => (lote.ListAndSchemeInformation.SchemeName[0].value = 'Utopia C2PA Trust List'))).rejects.toThrow('another trust list')
  })
})

describe('fetching a list', () => {
  afterEach(() => (vi.unstubAllGlobals(), vi.useRealTimers()))
  const memory = (sequence = 1) => ({ get: () => sequence, set: vi.fn() })
  const answer = (body: string, status = 200) => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date'] })
    const fetch = vi.fn(async (_url: string) => new Response(body, { status }))
    vi.stubGlobal('fetch', fetch)
    return fetch
  }

  it('asks Utopia’s server and remembers the version', async () => {
    const fetch = answer(signers)
    const seen = memory()
    expect((await fetchTrustList('c2pa', seen)).sequence).toBe(1)
    expect(fetch.mock.calls[0][0]).toBe('https://trust.utopia-world.dev/v1/latest/UTOPIA-C2PA-TRUST-LIST.jws')
    expect(seen.set).toHaveBeenCalledWith('c2pa', 1)
  })

  it('refuses one older than the last, and an error', async () => {
    answer(signers)
    const seen = memory(5)
    await expect(fetchTrustList('c2pa', seen)).rejects.toThrow('an old one')
    expect(seen.set).not.toHaveBeenCalled()
    answer('', 502)
    await expect(fetchTrustList('c2pa', memory())).rejects.toThrow('502')
  })
})

describe('a signer', () => {
  /** Stands in for the engine: trusts the signer if `root` is among the authorities it is given. */
  const engine = (root: string) =>
    vi.fn(async (pem: string) => {
      const trusted = pem.includes(root)
      const success = [{ code: 'claimSignature.validated' }, ...(trusted ? [{ code: 'signingCredential.trusted' }] : [])]
      return { store: { manifests: {}, validation_state: trusted ? 'Trusted' : 'Valid', validation_results: { activeManifest: { success } } }, resources: {} } as Report
    })
  const heading = (report: Report) => verdict(report, 'file')

  it('on C2PA’s list is verified, and Utopia’s list isn’t needed', async () => {
    const verify = engine('C2PA')
    expect(heading(await verifyWithLists(verify, { c2pa: 'C2PA', utopia: 'UTOPIA' })).heading).toBe('Verified')
    expect(verify).toHaveBeenCalledTimes(1)
  })

  it('only on Utopia’s list is said to be so', async () => {
    const { heading: said, detail } = heading(await verifyWithLists(engine('UTOPIA'), { c2pa: 'C2PA', utopia: 'UTOPIA' }))
    expect(said).toBe('Verified in Utopia')
    expect(detail).not.toContain('C2PA trust list')
  })

  it('on neither isn’t trusted', async () => {
    expect(heading(await verifyWithLists(engine('OTHER'), { c2pa: 'C2PA', utopia: 'UTOPIA' })).detail).toContain('not on the C2PA trust list or Utopia’s')
  })

  it('isn’t trusted if Utopia’s list can’t be had, and the page says why', async () => {
    const { heading: said, detail } = heading(await verifyWithLists(engine('UTOPIA'), { c2pa: 'C2PA' }))
    expect(said).toBe('Unchanged, but the signer isn’t trusted')
    expect(detail).toContain('couldn’t be checked')
  })
})
