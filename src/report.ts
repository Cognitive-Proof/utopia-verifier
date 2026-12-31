import type { Manifest, ManifestEntry, ManifestStore, VerificationOutcome } from 'c2pa-react-component-types'
import type { VerifierResult } from 'c2pa-react-cawg-component'

interface Status {
  code: string
  url?: string
  explanation?: string
}

interface ResourceRef {
  format: string
  identifier: string
}

interface ReportManifest {
  title?: string
  instance_id: string
  claim_generator?: string
  claim_generator_info?: { name: string }[]
  claim_version?: number
  signature_info?: Record<string, unknown>
  thumbnail?: ResourceRef
  assertions?: { label: string; data: unknown; instance?: number }[]
  ingredients?: { title?: string; active_manifest?: string; thumbnail?: ResourceRef }[]
  credentials?: unknown[]
}

/** c2pa-rs's reader report, with the thumbnails it refers to. */
export interface Report {
  store: {
    active_manifest?: string
    manifests: Record<string, ReportManifest>
    validation_status?: Status[]
    validation_results?: { activeManifest?: { success?: Status[]; informational?: Status[]; failure?: Status[] } }
    validation_state: 'None' | 'Invalid' | 'Valid' | 'Trusted'
  }
  resources: Record<string, { format: string; data: string }>
  /** The signer is on Utopia's trust list, and not on C2PA's. */
  trustedInUtopia?: boolean
  /** The signer is on no list this page could read, and Utopia's was not one of them. */
  utopiaListMissing?: boolean
  /** Utopia's list of who may certify people couldn't be used, so no certificate of a person's is trusted. */
  identityListMissing?: boolean
}

/** Reshapes c2pa-rs's report into what c2pa-react-component and the CAWG plugin display. */
export function toOutcome({ store, resources }: Report): VerificationOutcome {
  const url = (ref?: ResourceRef) => {
    const resource = ref && resources[ref.identifier]
    return resource ? `data:${resource.format};base64,${resource.data}` : undefined
  }
  const thumbnail = (ref?: ResourceRef) => (ref ? { ...ref, url: url(ref) } : undefined)
  // A label's second and later assertions carry an instance number, which the components expect as a suffix.
  const assertions = (m: ReportManifest) =>
    Object.fromEntries((m.assertions ?? []).map((a) => [a.instance ? `${a.label}__${a.instance}` : a.label, a.data]))

  const entries = Object.entries(store.manifests)
  const shared = (m: ReportManifest) => ({
    claimGenerator: m.claim_generator ?? null,
    claimGeneratorInfo: m.claim_generator_info ?? [],
    instanceId: m.instance_id,
    signatureInfo: m.signature_info ?? {},
    assertions: assertions(m),
    credentials: m.credentials ?? [],
  })

  return {
    state: store.validation_state === 'Trusted',
    manifests: entries.map(
      ([id, m]) =>
        ({
          ...shared(m),
          id,
          title: m.title ?? '',
          thumbnail: url(m.thumbnail) ?? null,
          ingredients: (m.ingredients ?? []).map((i) => ({ ...i, manifestId: i.active_manifest, thumbnail: url(i.thumbnail) ?? null })),
        }) as unknown as Manifest,
    ),
    manifestStore: store.active_manifest
      ? ({
          activeManifest: store.active_manifest,
          manifests: Object.fromEntries(
            entries.map(([label, m]) => [
              label,
              {
                ...shared(m),
                label,
                title: m.title,
                claim_version: m.claim_version,
                thumbnail: thumbnail(m.thumbnail),
                ingredients: (m.ingredients ?? []).map((i) => ({ ...i, thumbnail: thumbnail(i.thumbnail) })),
              } as unknown as ManifestEntry,
            ]),
          ),
          validation_status: store.validation_status,
          validation_results: store.validation_results,
          // The components have no `Trusted`; the page's own verdict says it.
          validation_state: store.validation_state === 'Trusted' ? 'Valid' : store.validation_state,
        } as unknown as ManifestStore)
      : undefined,
  }
}

/** Failures about who signed, not about what was signed. */
const CERTIFICATE_CODES = /^(signingCredential\.|cawg\.x509\.credential\.|cawg\.ica\.(untrusted_issuer|did_unavailable)$)/
export const ALTERED_CODES =
  /^(assertion\.\w+Hash\.mismatch|(assertion\.|ingredient\.)?hashedURI\.(mismatch|missing)|assertion\.missing|claimSignature\.mismatch|ingredient\.(manifest|claimSignature)\.(mismatch|missing))$/

/** The verdict on a manifest, in words. `what` is "text" or "file". */
export function verdict(report: Report, what: string): Pick<VerifierResult, 'tone' | 'heading' | 'detail'> {
  const { validation_state: state, validation_results: results } = report.store
  const failures = results?.activeManifest?.failure ?? []
  const codes = [...new Set([...failures, ...(report.store.validation_status ?? [])].map((f) => f.code))]
  const passed = (results?.activeManifest?.success ?? []).map((s) => s.code)
  const signerTrusted = passed.includes('signingCredential.trusted')
  const list = report.trustedInUtopia ? 'Utopia’s trust list' : 'the C2PA trust list'
  const missing = report.utopiaListMissing ? ' Utopia’s own trust list couldn’t be checked. Try again later.' : ''

  if (state === 'Trusted' && report.trustedInUtopia) {
    return {
      tone: 'good',
      heading: 'Verified in Utopia',
      detail: `The ${what} is unchanged since it was signed, and the signer is on Utopia’s trust list. That list is for testing: outside Utopia, nobody vouches for this signer.`,
    }
  }
  if (state === 'Trusted') {
    return { tone: 'good', heading: 'Verified', detail: `The ${what} is unchanged since it was signed, and the signer is on the C2PA trust list.` }
  }
  if (state === 'Valid') {
    return {
      tone: 'warning',
      heading: signerTrusted ? 'Unchanged, but an identity isn’t trusted' : 'Unchanged, but the signer isn’t trusted',
      detail: signerTrusted
        ? `The ${what} matches its signature and its signer is on ${list}. Not everything in its credentials could be trusted: ${codes.join(', ')}.${report.identityListMissing ? ' Utopia’s trust list for people’s certificates couldn’t be checked. Try again later.' : ''}`
        : missing
        ? `The ${what} matches its signature, but the signer is not on the C2PA trust list.${missing}`
        : `The ${what} matches its signature, but the signer is not on the C2PA trust list or Utopia’s, so who signed it is unconfirmed.`,
    }
  }
  if (codes.some((code) => ALTERED_CODES.test(code))) {
    return { tone: 'bad', heading: 'Changed or tampered with', detail: `The ${what} or its credentials don’t match what was signed: ${codes.join(', ')}.` }
  }
  const unchanged = passed.includes('claimSignature.validated') && passed.some((code) => /^assertion\.(data|bmff|boxes|collection)Hash\.match$/.test(code))
  if (unchanged && codes.every((code) => CERTIFICATE_CODES.test(code))) {
    // The engine calls the whole file invalid when it can't fetch the key of whoever vouches for a person.
    if (codes.includes('cawg.ica.did_unavailable') && !codes.some((code) => /\.(invalid|expired|revoked)$|ocsp\.revoked/.test(code))) {
      return {
        tone: 'warning',
        heading: 'Unchanged, but an identity couldn’t be checked',
        detail: `The ${what} matches its signature, but the service that says who signed it couldn’t be reached. Try again later.${signerTrusted ? '' : ` The software that signed it is not on the C2PA trust list${missing ? `.${missing}` : ' or Utopia’s.'}`}`,
      }
    }
    const reasons = [...new Set(failures.filter((f) => f.code === 'signingCredential.invalid').map((f) => f.explanation).filter(Boolean))]
    return {
      tone: 'bad',
      heading: 'Invalid signing certificate',
      detail: `The ${what} matches what was signed, but C2PA doesn’t accept the signer’s certificate${reasons.length ? `: ${reasons.join(', ')}` : ''}. Who signed it is unconfirmed.`,
    }
  }
  return { tone: 'bad', heading: 'Invalid credentials', detail: `Validation failed: ${codes.join(', ')}.` }
}
