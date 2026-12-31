// Reads Utopia's two signed trust lists (utopia-world, trust-list/README.md, whose checks these are). Trust comes from the
// signer pinned here, never from what a list or its server says about itself.
import type { Report } from './report'
import signerPem from './list-signer.pem?raw'

const BASE = 'https://trust.utopia-world.dev/v1/latest'
/** One key signs them all, so each must also say which list it is. */
export const LISTS = {
  c2pa: { file: 'UTOPIA-C2PA-TRUST-LIST.jws', name: 'Utopia C2PA Trust List' },
  cawg: { file: 'UTOPIA-CAWG-IDENTITY-TRUST-LIST.jws', name: 'Utopia CAWG Identity Trust List' },
}
export type ListId = keyof typeof LISTS
/** The server sleeps when unused, and takes a while to wake up. */
const TIMEOUT = 25_000
const TRUSTED = 'http://c2pa.org/conformance/trust-list/trusted'

/** The public key and dates in `list-signer.pem`, which a browser has no parser for. */
export const SIGNER = {
  key: 'MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE/mmWWLnw+KIg4gWRl3HzsaL4ZKGlwdWRZi+Zce176oydvlDXeGkCyOf7yCbLMc8GFzwYzafQBVClXr/VSH+fTxuWK+qeoJDvwQaKzsRGTKRSH5Up1rg3brkaoUJrBWZO',
  certificate: signerPem.replace(/-----[^-]+-----|\s/g, ''),
  from: Date.parse('2026-12-24T22:29:36Z'),
  until: Date.parse('2029-12-23T22:29:36Z'),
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

export interface TrustList {
  sequence: number
  /** The authorities it trusts now. Empty if there are none. */
  pem: string
}

/** Checks a list. Throws if any part of it isn't as it should be. */
export async function readTrustList(jws: string, id: ListId, now = Date.now(), minSequence = 1, signer = SIGNER): Promise<TrustList> {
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
  if (names.length !== 1 || names[0] !== LISTS[id].name) throw new Error('That is another trust list.')
  if (!(Date.parse(info.NextUpdate) >= now)) throw new Error('The trust list is out of date.')
  if (!Number.isSafeInteger(info.LoTESequenceNumber) || info.LoTESequenceNumber < minSequence) throw new Error('The trust list is an old one.')
  const pem = entities
    .flatMap((entity) => entity.TrustedEntityServices)
    .filter(({ ServiceInformation }) => ServiceInformation.ServiceStatus === TRUSTED)
    .flatMap(({ ServiceInformation }) => ServiceInformation.ServiceDigitalIdentity.X509Certificates)
    .map(({ val }) => `-----BEGIN CERTIFICATE-----\n${val.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`)
    .join('')
  return { sequence: info.LoTESequenceNumber, pem }
}

/** The highest version seen of each list, so that an older one can't be passed off as the latest. */
const seen = {
  get(id: ListId): number {
    try {
      return Number(localStorage.getItem(`trust-list-${id}`)) || 1
    } catch {
      return 1 // No storage in this browser: the other checks still hold
    }
  },
  set(id: ListId, sequence: number) {
    try {
      localStorage.setItem(`trust-list-${id}`, String(sequence))
    } catch {
      // As above
    }
  },
}

export async function fetchTrustList(id: ListId, memory = seen): Promise<TrustList> {
  const response = await fetch(`${BASE}/${LISTS[id].file}`, { credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(TIMEOUT) })
  if (!response.ok) throw new Error(`The trust list’s server answered ${response.status}.`)
  const list = await readTrustList(await response.text(), id, Date.now(), memory.get(id))
  memory.set(id, list.sequence)
  return list
}

/** Who a file's signer may be certified by. `utopia` is missing when Utopia's list couldn't be had or believed. */
export interface SignerTrust {
  c2pa: string
  utopia?: string
}

const signerTrusted = ({ store }: Report) => (store.validation_results?.activeManifest?.success ?? []).some(({ code }) => code === 'signingCredential.trusted')

/**
 * Checks a file against C2PA's own list, then, if that isn't enough, with Utopia's added. c2pa-rs doesn't say which list a
 * signer was on, and a signer trusted only in Utopia must not look like one on C2PA's.
 */
export async function verifyWithLists(verify: (trustPem: string) => Promise<Report>, { c2pa, utopia }: SignerTrust): Promise<Report> {
  const report = await verify(c2pa)
  const { validation_state: state } = report.store
  if (state === 'None' || state === 'Trusted') return report
  const known = signerTrusted(report)
  if (utopia === undefined) return { ...report, utopiaListMissing: !known }
  if (!utopia) return report
  const both = await verify(`${c2pa}\n${utopia}`)
  return { ...both, trustedInUtopia: !known && signerTrusted(both) }
}
