import type { ConsentEngine, ConsentTrust } from './consents'
import { AGGREGATORS, type RawEngine } from './delegations'
import type { EvidenceEngine } from './person'
import type { Report } from './report'
import { fetchTrustList, verifyWithLists, type ListId, type SignerTrust } from './trustlist'

export interface EngineRequest {
  bytes: Uint8Array
  format: string
  /** A manifest store held apart from the asset. Without it, the asset must carry its own. */
  manifest?: Uint8Array
  /** Checks the file's consents against this, instead of reporting on the file. */
  consents?: ConsentTrust
  /** Gives c2pa-rs's own two reports, as JSON text, instead of this page's. */
  raw?: boolean
  options?: { trustPem?: string; cawgTrustPem?: string; trustedCawgIssuers?: string[] }
}

/** A question about the evidence for a person's name, as JSON text: see wasm/src/evidence.rs. */
export interface EvidenceRequest {
  evidence: string
}

export type Engine = (request: Omit<EngineRequest, 'options' | 'consents' | 'raw'>) => Promise<Report>

async function pem(name: string): Promise<string> {
  const response = await fetch(`${import.meta.env.BASE_URL}trust/${name}`)
  const text = response.ok ? await response.text() : ''
  // Without its anchors, every signer would silently look untrusted.
  if (!text.includes('BEGIN CERTIFICATE')) throw new Error(`Could not load the trust list ${name}.`)
  return text
}

interface Trust {
  signers: SignerTrust
  cawgTrustPem?: string
}
/** How long the lists are used before they are asked for again. */
const KEEP = 10 * 60_000

type Waiting = Map<number, { resolve: (result: never) => void; reject: (error: Error) => void }>

let started: { worker: Worker; waiting: Waiting } | undefined
let trust: { until: number; found: Promise<Trust> } | undefined
let nextId = 0

function start() {
  if (started) return started
  const waiting: Waiting = new Map()
  const worker = new Worker(new URL('./engine.worker.ts', import.meta.url), { type: 'module' })
  worker.onmessage = ({ data }: MessageEvent<{ id: number; result?: never; error?: string; crashed?: boolean }>) => {
    const call = waiting.get(data.id)
    waiting.delete(data.id)
    if (data.error === undefined) call?.resolve(data.result as never)
    else call?.reject(new Error(data.error))
    // After a crash the engine's memory can't be relied on, so the next call gets a new one.
    if (data.crashed) worker.onerror?.(new ErrorEvent('error'))
  }
  worker.onerror = () => {
    for (const call of waiting.values()) call.reject(new Error('The C2PA engine stopped. Try again.'))
    worker.terminate()
    started = undefined
  }
  return (started = { worker, waiting })
}

/** A list that can't be had or believed vouches for nobody. The page still works, and says so. */
const utopiaList = (id: ListId) =>
  fetchTrustList(id).then(
    ({ pem }) => pem,
    (error) => {
      console.error(`Utopia’s trust list (${id}) can’t be used`, error)
      return undefined
    },
  )

async function readTrust(): Promise<Trust> {
  const [c2pa, utopia, cawgTrustPem] = await Promise.all([pem('c2pa-trust-list.pem'), utopiaList('c2pa'), utopiaList('cawg')])
  return { signers: { c2pa, utopia }, cawgTrustPem }
}

function currentTrust(): Promise<Trust> {
  if (trust && Date.now() < trust.until) return trust.found
  const mine = { until: Date.now() + KEEP, found: readTrust() }
  trust = mine
  // Not kept if any of it failed, so that the next file tries again.
  const forget = () => {
    if (trust === mine) trust = undefined
  }
  mine.found.then(({ signers, cawgTrustPem }) => (signers.utopia === undefined || cawgTrustPem === undefined) && forget(), forget)
  return mine.found
}

async function run<T>(request: Omit<EngineRequest, 'options'>, trustPem?: string): Promise<T> {
  const { signers, cawgTrustPem } = await currentTrust()
  const options = { trustPem: trustPem ?? signers.c2pa, cawgTrustPem, trustedCawgIssuers: AGGREGATORS }
  return send({ ...request, options })
}

function send<T>(request: EngineRequest | EvidenceRequest): Promise<T> {
  const { worker, waiting } = start()
  const id = nextId++
  return new Promise<T>((resolve, reject) => {
    waiting.set(id, { resolve, reject })
    worker.postMessage({ ...request, id })
  })
}

export const runEngine: Engine = async (request) => {
  const { signers, cawgTrustPem } = await currentTrust()
  const report = await verifyWithLists((trustPem) => run<Report>(request, trustPem), signers)
  return { ...report, identityListMissing: cawgTrustPem === undefined }
}

export const runConsentEngine: ConsentEngine = (file, consents) => run({ ...file, consents })

export const runRawEngine: RawEngine = (file) => run({ ...file, raw: true })

export const runEvidenceEngine: EvidenceEngine = async (question) => {
  // Without Utopia's list, no certificate of a person's is trusted
  const roots = question.about === 'certificates' ? { roots: (await currentTrust()).cawgTrustPem ?? '' } : {}
  return JSON.parse(await send<string>({ evidence: JSON.stringify({ ...question, ...roots }) }))
}
