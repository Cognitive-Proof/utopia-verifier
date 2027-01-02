// Checks the permission of an agent that signed for a person: CAWG's draft "Delegated signing using ZCAP", Route A. The
// engine checks the identity credential, but knows nothing of the delegation inside it. The rules are the delegation
// service's own code.
import { setDelegationCheck, type DelegationCheck } from 'c2pa-react-cawg-component'
import { decode } from 'cborg'
import { checkEvidence, DelegationError, didWebHost, type Problem, type Use } from '../../utopia-delegate/src/zcap/profile'
import { checkPerson, type PersonResult } from './person'
import { ALTERED_CODES, type Report } from './report'

/** Services whose word this page takes on who a person is and what they allowed. Until Utopia's list of them is published. */
export const AGGREGATORS = ['did:web:delegate.utopia-world.dev']

/** Reads a file's signed data as it is in the file: c2pa-rs's `[summary, detailed]` reports, as JSON text. */
export type RawEngine = (file: { bytes: Uint8Array; format: string }) => Promise<string[]>

/** Says whether the file proves the name of the person: `checkPerson` with what the page trusts. */
export type PersonChecker = (signed: Parameters<typeof checkPerson>[0]) => Promise<PersonResult>

export type DelegationResult = DelegationCheck & { name: string; agent?: string }
export type DelegationChecker = (report: Report, file: { bytes: Uint8Array; format: string }) => Promise<DelegationResult[]>

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const isEvidence = (v: unknown): v is Obj => isObj(v) && [v.type].flat().includes('CawgDelegationEvidence')
const evidenceOf = ({ evidence }: Obj) => (Array.isArray(evidence) ? evidence : [evidence]).filter(isEvidence)
const fromBase64 = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0))

/** The time in an RFC 3161 token (RFC 5652's SignedData around a TSTInfo). The engine has checked that the token is good. */
export function tokenTime(token: Uint8Array): number {
  const read = (at: number, tag: number) => {
    let length = token[at + 1]
    let start = at + 2
    if (length >= 0x80) {
      const size = length & 0x7f
      length = 0
      for (let i = 0; i < size; i++) length = length * 256 + token[start++]
    }
    // Written so that NaN, from reading past the end, fails too
    if (token[at] !== tag || !(start + length <= token.length)) throw new Error('not a time stamp token')
    return { start, end: start + length }
  }
  const [SEQUENCE, SET, INTEGER, OCTETS, OID, TIME, FIRST] = [0x30, 0x31, 0x02, 0x04, 0x06, 0x18, 0xa0]
  const signedData = read(read(read(read(0, SEQUENCE).start, OID).end, FIRST).start, SEQUENCE)
  const content = read(read(read(signedData.start, INTEGER).end, SET).end, SEQUENCE)
  const info = read(read(read(read(content.start, OID).end, FIRST).start, OCTETS).start, SEQUENCE)
  const serial = read(read(read(read(info.start, INTEGER).end, OID).end, SEQUENCE).end, INTEGER)
  const time = read(serial.end, TIME)
  const text = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\.\d+)?Z$/.exec(new TextDecoder().decode(token.slice(time.start, time.end)))
  if (!text) throw new Error('the time stamp has no time')
  const [, year, month, day, hour, minute, second, fraction = ''] = text
  return Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}${fraction.slice(0, 4)}Z`)
}

/** What was really signed. The engine's report leaves out who the credential is about, and the time. */
function readSignature(assertion: unknown) {
  if (!isObj(assertion) || typeof assertion.signature !== 'string') throw new Error('no signature')
  const cose = fromBase64(assertion.signature)
  // A tagged COSE_Sign1
  if (cose[0] !== 0xd2) throw new Error('not a COSE_Sign1')
  const [, unprotected, payload] = decode(cose.slice(1), { useMaps: true }) as [Uint8Array, Map<unknown, unknown>, Uint8Array]
  const stamp = unprotected.get('sigTst2') as Map<string, Map<string, Uint8Array>[]> | undefined
  const token = stamp?.get('tstTokens')?.[0]?.get('val')
  return { credential: JSON.parse(new TextDecoder().decode(payload)) as Obj, payload: assertion.signer_payload, token }
}

const WHY: Record<Problem, string> = {
  malformed: 'The permission isn’t written as it should be',
  unsupported: 'The permission is of a kind this page can’t check',
  proof_invalid: 'The permission, or the agent’s use of it, was changed or signed with the wrong key',
  principal_mismatch: 'The permission is from somebody else',
  asset_mismatch: 'The agent’s signature is for another file',
  action_not_allowed: 'The permission doesn’t cover this role',
  expired: 'The file was signed outside the time of the permission',
  revoked: 'The permission was revoked',
  status_missing: 'Whoever can revoke the permission isn’t at the service that says who gave it',
  time_stamp_missing: 'There is no time stamp, so when the file was signed is unknown',
}
const OPEN: Problem[] = ['unsupported', 'status_missing', 'time_stamp_missing']

const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const roleName = (role: string) => role.replace(/^cawg\./, '')

/** Without this, a browser that lacks Ed25519 would make every signature look false. */
const canCheck = () => crypto.subtle.importKey('raw', new Uint8Array(32).fill(1, 0, 1), { name: 'Ed25519' }, false, ['verify']).then(() => true, () => false)

/** What the engine found about the credential around the permission. Undefined if all is well. */
function credentialProblem({ store }: Report, label: string): DelegationCheck['checks'][number] | undefined {
  const { success = [], failure = [], informational = [] } = store.validation_results?.activeManifest ?? {}
  const place = `${store.active_manifest}/c2pa.assertions/${label}`
  const about = (list: typeof success) => list.filter(({ code, url }) => code.startsWith('cawg.') && url?.endsWith(place)).map(({ code }) => code)
  const problems = [...about(failure), ...about(informational)]
  if (failure.some(({ code }) => ALTERED_CODES.test(code))) return { outcome: 'bad', text: 'The file was changed after it was signed' }
  const serious = problems.filter((code) => !['cawg.ica.did_unavailable', 'cawg.ica.untrusted_issuer'].includes(code))
  if (serious.length) return { outcome: 'bad', text: `The identity credential doesn’t hold: ${serious.join(', ')}` }
  if (problems.includes('cawg.ica.untrusted_issuer')) return { outcome: 'warning', text: 'The service that says who gave the permission isn’t one this page trusts' }
  if (problems.length) return { outcome: 'warning', text: 'The service that says who gave the permission couldn’t be reached' }
  return about(success).includes('cawg.ica.credential_valid') ? undefined : { outcome: 'warning', text: 'The identity credential could not be confirmed' }
}

async function check(report: Report, label: string, raw: () => Promise<unknown>, person: PersonChecker): Promise<DelegationCheck & { use?: Use }> {
  const problem = credentialProblem(report, label)
  if (problem?.outcome === 'bad') return { status: 'invalid', checks: [problem] }
  if (!(await canCheck())) return { status: 'unconfirmed', checks: [{ outcome: 'warning', text: 'This browser can’t check Ed25519 signatures' }] }
  const { credential, payload, token } = readSignature(await raw())
  const evidence = evidenceOf(credential)
  const subject = isObj(credential.credentialSubject) ? credential.credentialSubject.id : undefined
  try {
    if (evidence.length !== 1) throw new DelegationError('malformed', 'one permission expected')
    const use = await checkEvidence(evidence[0].invocation, { payload, subject, signedAt: token && tokenTime(token) }, { disclosure: true })
    const { created, expires, status } = use.permission
    // Only the service itself may say what was revoked: `AGGREGATORS` ties the credential's issuer to its host
    const host = typeof credential.issuer === 'string' ? didWebHost(credential.issuer) : undefined
    if (!host || didWebHost(status.statusListIssuer) !== host) throw new DelegationError('status_missing', 'the status list is another host’s')
    const ok: DelegationCheck['checks'] = [
      { outcome: 'ok', text: `The agent signed this file as ${roleName(use.role)}, which the permission allows` },
      { outcome: 'ok', text: `It signed on ${when(tokenTime(token!))}. The permission ran from ${when(created)} to ${when(expires)}` },
    ]
    // Who the person is, is only worth telling once the service and the permission are certain
    if (problem) return { status: 'unconfirmed', checks: [problem, ...ok], use }
    const { outcome, by, checks } = await person({ credential, use, signedAt: tokenTime(token!) })
    if (outcome === 'invalid') return { status: 'invalid', checks: [...ok, ...checks], use }
    return { status: 'valid', checks: [{ outcome: 'ok', text: 'The permission was used by a service this page trusts' }, ...ok], person: { outcome, by, checks }, use }
  } catch (error) {
    if (!(error instanceof DelegationError)) throw error
    const reason = error.code.slice('cawg.delegation.'.length) as Problem
    const open = OPEN.includes(reason)
    return { status: open ? 'unconfirmed' : 'invalid', checks: [...(problem ? [problem] : []), { outcome: open ? 'warning' : 'bad', text: WHY[reason] }] }
  }
}

/** Checks the active manifest's delegations and leaves each result where the CAWG cards and text boxes look for it. */
export const createDelegationChecker =
  (engine: RawEngine, person: PersonChecker): DelegationChecker =>
  async (report, file) => {
    const { active_manifest: active = '', manifests } = report.store
    let detailed: Promise<Obj> | undefined
    const raw = async (label: string) => {
      detailed ??= engine(file).then(([, text]) => JSON.parse(text).manifests[active].assertion_store)
      return (await detailed)[label]
    }
    const results: DelegationResult[] = []
    for (const { label: name, instance, data } of manifests[active]?.assertions ?? []) {
      if (name !== 'cawg.identity' || !isObj(data) || !evidenceOf(data).length) continue
      const label = instance ? `${name}__${instance}` : name
      const { use, ...result } = await check(report, label, () => raw(label), person).catch((error): Awaited<ReturnType<typeof check>> => {
        console.error('Checking the delegation failed', error)
        return { status: 'unconfirmed', checks: [{ outcome: 'warning', text: 'It could not be checked' }] }
      })
      setDelegationCheck(data, result)
      const [identity] = [data.verifiedIdentities].flat()
      results.push({ ...result, name: isObj(identity) && typeof identity.name === 'string' ? identity.name : 'someone who isn’t named', agent: use?.permission.name })
    }
    return results
  }
