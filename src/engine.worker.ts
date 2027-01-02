// Runs c2pa-rs off the main thread, so a large file doesn't freeze the page.
import init, { check_consents, check_evidence, read_consents, verify, verify_detached } from './wasm/verifier.js'
import wasmUrl from './wasm/verifier_bg.wasm?url'
import type { EngineRequest, EvidenceRequest } from './engine'

const ready = init({ module_or_path: wasmUrl })

self.onmessage = async ({ data }: MessageEvent<(EngineRequest | EvidenceRequest) & { id: number }>) => {
  try {
    await ready
    const result = 'evidence' in data
      ? check_evidence(data.evidence)
      : data.raw
      ? await read_consents(data.bytes, data.format, data.options)
      : data.consents
      ? check_consents(await read_consents(data.bytes, data.format, data.options), { ...data.consents, cawgTrustPem: data.options?.cawgTrustPem })
      : data.manifest
      ? await verify_detached(data.manifest, data.bytes, data.format, data.options)
      : await verify(data.bytes, data.format, data.options)
    self.postMessage({ id: data.id, result })
  } catch (error) {
    self.postMessage({ id: data.id, error: error instanceof Error ? error.message : String(error), crashed: error instanceof WebAssembly.RuntimeError })
  }
}
