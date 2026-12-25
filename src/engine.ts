import type { ConsentEngine, ConsentTrust } from './consents'
import { AGGREGATORS, type RawEngine } from './delegations'
import type { Report } from './report'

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

export type Engine = (request: Omit<EngineRequest, 'options' | 'consents' | 'raw'>) => Promise<Report>

async function pem(name: string): Promise<string> {
  const response = await fetch(`${import.meta.env.BASE_URL}trust/${name}`)
  const text = response.ok ? await response.text() : ''
  // Without its anchors, every signer would silently look untrusted.
  if (!text.includes('BEGIN CERTIFICATE')) throw new Error(`Could not load the trust list ${name}.`)
  return text
}

type Waiting = Map<number, { resolve: (result: never) => void; reject: (error: Error) => void }>

let started: { worker: Worker; waiting: Waiting } | undefined
let trust: Promise<EngineRequest['options']> | undefined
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

async function readTrust(): Promise<EngineRequest['options']> {
  const [trustPem, cawgTrustPem] = await Promise.all([pem('c2pa-trust-list.pem'), pem('utopia-cawg-identity-root-g1.pem')])
  return { trustPem, cawgTrustPem, trustedCawgIssuers: AGGREGATORS }
}

async function run<T>(request: Omit<EngineRequest, 'options'>): Promise<T> {
  // Not kept if any of it failed, so that the next file tries again.
  trust ??= readTrust().catch((error) => {
    trust = undefined
    throw error
  })
  const options = await trust
  const { worker, waiting } = start()
  const id = nextId++
  return new Promise<T>((resolve, reject) => {
    waiting.set(id, { resolve, reject })
    worker.postMessage({ ...request, options, id })
  })
}

export const runEngine: Engine = (request) => run<Report>(request)

export const runConsentEngine: ConsentEngine = (file, consents) => run({ ...file, consents })

export const runRawEngine: RawEngine = (file) => run({ ...file, raw: true })
