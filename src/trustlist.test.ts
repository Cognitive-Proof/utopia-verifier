import { readFileSync } from 'node:fs'
import { X509Certificate } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { readTrustList, SIGNER } from './trustlist'

// As published on 12 December 2026.
const real = readFileSync(new URL('./fixtures/cawg-trust-list.jws', import.meta.url), 'utf8').trim()
const NOW = Date.parse('2026-12-24T12:00:00Z')
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const decode = (part: string) => JSON.parse(Buffer.from(part, 'base64url').toString())

it('pins the key and dates of the signer’s certificate', () => {
  const pinned = new X509Certificate(readFileSync(new URL('./list-signer.pem', import.meta.url)))
  expect(SIGNER.key).toBe(pinned.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'))
  expect([SIGNER.from, SIGNER.until]).toEqual([Date.parse(pinned.validFrom), Date.parse(pinned.validTo)])
})

it('gives the authorities on the published list', async () => {
  const pem = await readTrustList(real, NOW)
  expect(new X509Certificate(pem).subject).toContain('CN=NotSSL Example CAWG Root')
})

describe('is refused', () => {
  const [header, payload, signature] = real.split('.')
  const changed = decode(payload)
  changed.LoTE.TrustedEntitiesList = []

  it.each([
    ['when changed', [header, encode(changed), signature].join('.'), NOW, 'doesn’t verify'],
    ['when out of date', real, Date.parse('2027-02-01T00:00:00Z'), 'out of date'],
    ['with another algorithm', [encode({ ...decode(header), alg: 'none' }), payload, ''].join('.'), NOW, 'unknown way'],
    ['with another certificate', [encode({ ...decode(header), x5c: ['AAAA'] }), payload, signature].join('.'), NOW, 'another signer'],
    ['when it is not a list', '<html>', NOW, 'not a signed list'],
  ])('%s', async (_, jws, now, reason) => {
    await expect(readTrustList(jws, now)).rejects.toThrow(reason)
  })

  it('when older than one seen before', async () => {
    await expect(readTrustList(real, NOW, SIGNER, 11)).rejects.toThrow('an old one')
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
    return readTrustList(`${input}.${Buffer.from(signature).toString('base64url')}`, NOW, { ...SIGNER, key })
  }

  it('leaves out an authority no longer trusted', async () => {
    const pem = await sign((lote) => {
      lote.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation.ServiceStatus = 'http://c2pa.org/conformance/trust-list/untrusted'
    })
    expect(pem).toBe('')
  })

  it('is refused if it is another of its lists', async () => {
    await expect(sign((lote) => (lote.ListAndSchemeInformation.SchemeName[0].value = 'C2PA Trust List (DEV)'))).rejects.toThrow('another trust list')
  })
})
