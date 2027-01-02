// What a file's consents are checked against: the Utopia CA, Utopia's card issuer, and the consent registry's record.
import { setConsentCheck, type ConsentCheck } from 'c2pa-react-cawg-component'
import type { Report } from './report'

/** Registries whose word this page takes on whether a consent still stands. A file can't add one. */
const REGISTRIES: Record<string, { did: string; document: string }> = {
  'https://consent.utopia-world.dev': {
    did: 'did:web:consent.utopia-world.dev',
    document: 'https://consent.utopia-world.dev/.well-known/did.json',
  },
}

/** Issuers whose identity cards this page takes as proof of a name. */
export const CARD_ISSUERS: Record<string, { document: string; context: string; contextFile: string }> = {
  'did:web:citizens.utopia-world.dev': {
    document: 'https://citizens.utopia-world.dev/.well-known/did.json',
    context: 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld',
    contextFile: 'trust/CitizenCard-v1.jsonld',
  },
}

/** Governance frameworks this page trusts, and where their trust registries answer (TRQP). */
const FRAMEWORKS: Record<string, string> = {
  'did:web:registry.cognitive-proof.com': '/trust-registry/guild/authorization',
}

/** Where status lists are read from, by the origin a credential names. The Guild's doesn't allow browser requests, so it is forwarded. */
const STATUS_LISTS: Record<string, string> = {
  'https://consent.cognitive-proof.com': '/status-lists/guild',
  'https://citizens.utopia-world.dev': 'https://citizens.utopia-world.dev',
}

/** These services sleep when unused, and take a while to wake up. */
const TIMEOUT = 25_000

export interface ConsentTrust {
  cardIssuers: { didDocument: unknown; contexts: Record<string, unknown> }[]
  records: Record<string, { record: unknown; keys: string[] }>
  statusLists: Record<string, unknown>
  answers: Answer[]
}

/** What a trust registry said: may `entity` do `action` for this type of credential? */
export interface Answer extends Question {
  authorized: boolean
}
interface Question {
  entity: string
  authority: string
  action: 'issue' | 'publish-status'
  resource: string
  time?: string
}

/** A consent's result, and which credential in the active manifest it is about. */
export type PlacedCheck = ConsentCheck & { label: string; index: number }

export type ConsentEngine = (file: { bytes: Uint8Array; format: string }, trust: ConsentTrust) => Promise<PlacedCheck[]>

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v])

async function json(url: string, body?: unknown): Promise<Obj> {
  const headers: Record<string, string> = { accept: 'application/json' }
  if (body) headers['content-type'] = 'application/json'
  const response = await fetch(url, { method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined, headers, credentials: 'omit', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(TIMEOUT) })
  const answer: unknown = response.ok ? await response.json() : undefined
  if (!isObj(answer)) throw new Error(`${url} answered ${response.status}`)
  return answer
}

/** Where to read a status list, if it is from a place this page trusts. */
function listAddress(url: unknown): string | undefined {
  if (typeof url !== 'string' || !URL.canParse(url)) return undefined
  const { origin, pathname } = new URL(url)
  return Object.hasOwn(STATUS_LISTS, origin) && /^\/status\/[\w-]+$/.test(pathname) && origin + pathname === url ? STATUS_LISTS[origin] + pathname : undefined
}

const listsOf = (credential: Obj) => list(credential.credentialStatus).flatMap((entry) => (isObj(entry) ? [entry.statusListCredential] : []))

/** The type a framework's trust registry knows a consent by, as consent-a-tron picks it. */
const industryType = ({ type }: Obj) =>
  (Array.isArray(type) ? type : []).find((t): t is string => typeof t === 'string' && t !== 'VerifiableCredential' && t !== 'CawgConsentCredential') ??
  'CawgConsentCredential'

/** The credentials in the active manifest, by the place the engine gives for them. */
function credentialsOf({ store }: Report): Map<string, Obj> {
  const found = new Map<string, Obj>()
  const active = store.active_manifest ? store.manifests[store.active_manifest] : undefined
  for (const { label, instance, data } of active?.assertions ?? []) {
    if (label !== 'cawg.consent' || !isObj(data)) continue
    list(data.credentials).forEach((credential, i) => isObj(credential) && found.set(`${instance ? `${label}__${instance}` : label}/${i}`, credential))
  }
  return found
}

/** Finds what the consents need from the outside. What can't be had is left out, and the engine says what that leaves open. */
export async function gatherTrust(credentials: Iterable<Obj>, get = json): Promise<ConsentTrust> {
  const records = new Set<string>()
  const issuers = new Set<string>()
  const lists = new Map<string, string>()
  const governed: { credential: Obj; authority: string }[] = []
  const wantLists = (credential: Obj) => {
    for (const url of listsOf(credential)) {
      const address = listAddress(url)
      if (address) lists.set(url as string, address)
    }
  }
  for (const credential of credentials) {
    const { credentialSubject, proof, governanceFramework } = credential
    const authority = isObj(governanceFramework) ? governanceFramework.id : undefined
    if (typeof authority === 'string' && Object.hasOwn(FRAMEWORKS, authority)) {
      governed.push({ credential, authority })
      // Without the framework's trust registry, no list of its could be believed.
      wantLists(credential)
    }
    const record = isObj(credentialSubject) && isObj(credentialSubject.consentRecord) ? credentialSubject.consentRecord.id : undefined
    if (typeof record === 'string' && URL.canParse(record) && Object.hasOwn(REGISTRIES, new URL(record).origin)) records.add(record)
    for (const p of list(proof)) {
      const identity = isObj(p) && isObj(p.signerIdentity) ? p.signerIdentity : undefined
      const issuer = isObj(identity?.credential) ? identity.credential.issuer : undefined
      if (typeof issuer === 'string' && Object.hasOwn(CARD_ISSUERS, issuer)) {
        issuers.add(issuer)
        wantLists(identity!.credential as Obj)
      }
    }
  }

  const trust: ConsentTrust = { cardIssuers: [], records: {}, statusLists: {}, answers: [] }
  const asked = new Set<string>()
  const ask = async (question: Question) => {
    const { entity, authority, action, resource, time } = question
    const key = JSON.stringify([entity, authority, action, resource, time])
    if (asked.has(key)) return
    asked.add(key)
    const answer = await get(FRAMEWORKS[authority], {
      entity_id: entity,
      authority_id: authority,
      action,
      resource,
      ...(time !== undefined && { context: { time } }),
    })
    const same = answer.entity_id === entity && answer.authority_id === authority && answer.action === action && answer.resource === resource
    if (same && typeof answer.authorized === 'boolean') trust.answers.push({ ...question, authorized: answer.authorized })
  }
  const fetched = new Map([...lists].map(([url, address]) => [url, get(address)]))
  await Promise.allSettled([
    ...[...fetched].map(async ([url, found]) => {
      trust.statusLists[url] = await found
    }),
    ...governed.flatMap(({ credential, authority }) => {
      const resource = industryType(credential)
      return [
        ...(typeof credential.issuer === 'string'
          ? [ask({ entity: credential.issuer, authority, action: 'issue', resource, ...(typeof credential.validFrom === 'string' && { time: credential.validFrom }) })]
          : []),
        ...listsOf(credential).map(async (url) => {
          const publisher = (await fetched.get(url as string))?.issuer
          if (typeof publisher === 'string') await ask({ entity: publisher, authority, action: 'publish-status', resource })
        }),
      ]
    }),
    ...[...records].map(async (url) => {
      const registry = REGISTRIES[new URL(url).origin]
      const [record, document] = await Promise.all([get(url), get(registry.document)])
      if (document.id !== registry.did) return
      const allowed = list(document.assertionMethod)
      const keys = list(document.verificationMethod).flatMap((m) =>
        isObj(m) && allowed.includes(m.id) && typeof m.publicKeyMultibase === 'string' ? [`did:key:${m.publicKeyMultibase}`] : [],
      )
      trust.records[url] = { record, keys }
    }),
    ...[...issuers].map(async (did) => {
      const { document, context, contextFile } = CARD_ISSUERS[did]
      const [didDocument, content] = await Promise.all([get(document), get(import.meta.env.BASE_URL + contextFile)])
      if (didDocument.id === did) trust.cardIssuers.push({ didDocument, contexts: { [context]: content } })
    }),
  ])
  return trust
}

export type ConsentChecker = (report: Report, file: { bytes: Uint8Array; format: string }) => Promise<ConsentCheck[]>

/** Checks the active manifest's consents and leaves each result where the CAWG cards and text boxes look for it. */
export const createConsentChecker =
  (engine: ConsentEngine, gather: (credentials: Iterable<Obj>) => Promise<ConsentTrust> = gatherTrust): ConsentChecker =>
  async (report, file) => {
    const credentials = credentialsOf(report)
    if (credentials.size === 0) return []
    const results = new Map<string, ConsentCheck>()
    try {
      for (const { label, index, ...check } of await engine(file, await gather(credentials.values()))) results.set(`${label}/${index}`, check)
    } catch (error) {
      console.error('Checking the consents failed', error)
    }
    return [...credentials].map(([place, credential]) => {
      const check = results.get(place) ?? { status: 'unconfirmed', checks: [{ outcome: 'warning', text: 'It could not be checked' }] }
      setConsentCheck(credential, check)
      return check
    })
  }
