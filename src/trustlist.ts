// Reads a signed CAWG identity trust list. NOT USED by the page yet: it waits for Utopia's own list, planned at
// trust.utopia-world.dev (utopia-world/PLAN.md, phase 1, step 5), which will come from the same pipeline as Cognitive
// Proof's test list. Until then the name, signer and version here, and the tests, are those of Cognitive Proof's.
// The checks are those in docs/CONSUMERS.md of c2pa-trust-list-dev. Trust comes from the signer pinned here, never from
// what the list says about itself.
import signerPem from './list-signer.pem?raw'

const NAME = 'CAWG Identity Trust List (DEV / TEST)'
/** The version published when this was written. An older one is a replay. */
const MIN_SEQUENCE = 10
const TRUSTED = 'http://c2pa.org/conformance/trust-list/trusted'

/** The public key and dates in `list-signer.pem`, which a browser has no parser for. */
export const SIGNER = {
  key: 'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEy/Y/eidltF9BJADSWefyyOBRH4fuCkpPFNdLYXHeWgIP9Tzr5twVIsRKUWlUf4/tcLON/iheli+bmuIClQYJi59RbYa5K/lrY8DYnWkgsxe2e3SsY6m2k64SPbI2Lnsh',
  certificate: signerPem.replace(/-----[^-]+-----|\s/g, ''),
  from: Date.parse('2026-10-20T15:48:55Z'),
  until: Date.parse('2027-10-20T15:48:55Z'),
}

const fromBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0))
const fromBase64Url = (text: string) => fromBase64(text.replace(/-/g, '+').replace(/_/g, '/'))
const toBase64Url = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const json = (part: string) => JSON.parse(new TextDecoder().decode(fromBase64Url(part)))

interface List {
  LoTE: {
    ListAndSchemeInformation: { LoTESequenceNumber: number; SchemeName: { lang: string; value: string }[]; NextUpdate: string }
    TrustedEntitiesList?: {
      TrustedEntityServices: {
        ServiceInformation: { ServiceStatus: string; ServiceDigitalIdentity: { X509Certificates: { val: string }[] } }
      }[]
    }[]
  }
}

/** The authorities the list trusts now, as PEM. Throws if any part of it isn't as it should be. */
export async function readTrustList(jws: string, now = Date.now(), signer = SIGNER, minSequence = MIN_SEQUENCE): Promise<string> {
  const parts = jws.trim().split('.')
  if (parts.length !== 3) throw new Error('The trust list is not a signed list.')
  const [header, payload, signature] = parts
  const { alg, crit, iat, x5c, 'x5t#S256': thumbprint } = json(header)
  const within = (time: number) => time >= signer.from && time <= signer.until
  if (alg !== 'ES384' || crit !== undefined) throw new Error('The trust list is signed in an unknown way.')
  if (!Number.isSafeInteger(iat) || !within(iat * 1000) || !within(now)) throw new Error('The certificate of the trust list’s signer is out of date.')
  const digest = await crypto.subtle.digest('SHA-256', fromBase64(signer.certificate))
  if (x5c?.[0] !== signer.certificate || thumbprint !== toBase64Url(digest)) throw new Error('The trust list has another signer.')
  const key = await crypto.subtle.importKey('spki', fromBase64(signer.key), { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify'])
  const signed = new TextEncoder().encode(`${header}.${payload}`)
  if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, fromBase64Url(signature), signed))) {
    throw new Error('The signature on the trust list doesn’t verify.')
  }

  const { ListAndSchemeInformation: info, TrustedEntitiesList: entities = [] } = (json(payload) as List).LoTE
  const names = info.SchemeName.filter(({ lang }) => lang === 'en').map(({ value }) => value)
  if (names.length !== 1 || names[0] !== NAME) throw new Error('That is another trust list.')
  if (!(Date.parse(info.NextUpdate) >= now)) throw new Error('The trust list is out of date.')
  if (!(info.LoTESequenceNumber >= minSequence)) throw new Error('The trust list is an old one.')
  return entities
    .flatMap((entity) => entity.TrustedEntityServices)
    .filter(({ ServiceInformation }) => ServiceInformation.ServiceStatus === TRUSTED)
    .flatMap(({ ServiceInformation }) => ServiceInformation.ServiceDigitalIdentity.X509Certificates)
    .map(({ val }) => `-----BEGIN CERTIFICATE-----\n${val.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`)
    .join('')
}
