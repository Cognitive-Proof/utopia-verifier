import type { VerifierInput, VerifierResult } from 'c2pa-react-cawg-component'
import type { ConsentChecker } from './consents'
import type { Engine } from './engine'
import type { Lookup } from './lookup'
import { toOutcome, verdict, type Report } from './report'
import { findWatermarks, stripSelectors } from './watermark'

/** The most sources shown for one text. */
const MAX_WATERMARKS = 10
const MAX_EXCERPT_MATCHES = 3

const encode = (text: string) => new TextEncoder().encode(text)
const words = (text: string) => stripSelectors(text).normalize('NFC').replace(/\s+/g, ' ').trim()

const result = (id: string, report: Report, what: string): VerifierResult => ({ id, ...verdict(report, what), outcome: toOutcome(report) })

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** Adds the consents to the verdict. A bad or withdrawn one matters even when the file itself is in order. */
function withConsents(verified: VerifierResult, consents: Awaited<ReturnType<ConsentChecker>>): VerifierResult {
  if (consents.length === 0) return verified
  const count = (status: string) => consents.filter((c) => c.status === status).length
  const parts = [
    count('valid') && `${count('valid')} valid`,
    count('unconfirmed') && `${count('unconfirmed')} not fully confirmed`,
    count('withdrawn') && `${count('withdrawn')} withdrawn`,
    count('invalid') && `${count('invalid')} not valid`,
  ].filter(Boolean)
  const problem = count('withdrawn') + count('invalid') > 0
  return {
    ...verified,
    tone: count('invalid') > 0 ? 'bad' : problem && verified.tone === 'good' ? 'warning' : verified.tone,
    detail: `${verified.detail ?? ''} It holds ${plural(consents.length, 'consent', 'consents')}: ${parts.join(', ')}.`.trim(),
  }
}

export function createVerifier(engine: Engine, lookup: Lookup, checkConsents: ConsentChecker = async () => []) {
  /** A manifest carried in the text itself: a C2PATextManifestWrapper, or a delimited block in structured text. */
  async function embedded(text: string): Promise<{ report: Report; bytes: Uint8Array; format: string } | undefined> {
    const format = text.includes('-----BEGIN C2PA MANIFEST-----') ? 'text/markdown' : text.includes('\u{feff}') ? 'text/plain' : undefined
    if (!format) return undefined
    const bytes = encode(text)
    const report = await engine({ bytes, format })
    // A textarea turns CRLF into LF, which would make an untouched Windows text look tampered with.
    if (report.store.validation_state === 'Invalid') {
      const crlfBytes = encode(text.replace(/\r?\n/g, '\r\n'))
      const crlf = await engine({ bytes: crlfBytes, format })
      if (crlf.store.validation_state !== 'Invalid') return { report: crlf, bytes: crlfBytes, format }
    }
    return report.store.validation_state === 'None' ? undefined : { report, bytes, format }
  }

  /** Checks a repository's manifest against its signed original, then the pasted text against that original. */
  async function stored(manifestId: string, pasted: string, similarity?: number): Promise<VerifierResult> {
    const [manifest, original] = await Promise.all([lookup.manifest(manifestId), lookup.original(manifestId)])
    if (!manifest || !original) {
      return {
        id: manifestId,
        tone: 'neutral',
        heading: manifest ? 'Signed original not found' : 'Manifest not found',
        detail: `The text points to ${manifestId}, but the Utopia lookup service has no ${manifest ? 'original to check it against' : 'manifest for it'}.`,
      }
    }
    const report = await engine({ manifest, bytes: original, format: 'text/plain' })
    // The repository only points at a manifest, so make sure it is the one the text names.
    if (report.store.active_manifest !== manifestId) {
      return { id: manifestId, tone: 'bad', heading: 'Wrong manifest', detail: `The lookup service returned a different manifest from ${manifestId}.` }
    }

    const checked = result(manifestId, report, 'signed original')
    const a = words(pasted)
    const b = words(new TextDecoder().decode(original))
    if (b.includes(a)) {
      const amount = a === b ? 'Your text is the whole signed original.' : 'Your text is an exact excerpt of the signed original.'
      return { ...checked, detail: `${amount} ${checked.detail}` }
    }
    const score = similarity === undefined ? '' : ` It is a ${Math.round(similarity)}% match.`
    return {
      ...checked,
      tone: checked.tone === 'bad' ? 'bad' : 'warning',
      heading: 'Your text differs from the signed original',
      detail: `Its wording was changed, or it has other text around it.${score} About the original: ${checked.heading}. ${checked.detail}`,
    }
  }

  async function verifyText(text: string): Promise<VerifierResult[]> {
    const own = await embedded(text)
    if (own) return [withConsents(result('embedded', own.report, 'text'), await checkConsents(own.report, own))]

    const marks = findWatermarks(text)
    if (marks.length > 0) return Promise.all(marks.slice(0, MAX_WATERMARKS).map((mark) => stored(`urn:c2pa:${mark}`, text)))

    const matches = await lookup.byExcerpt(stripSelectors(text))
    if (matches.length > 0) {
      return Promise.all(matches.slice(0, MAX_EXCERPT_MATCHES).map((m) => stored(m.manifestId, text, m.similarityScore)))
    }
    return [
      {
        id: 'none',
        tone: 'neutral',
        heading: 'No Content Credentials found',
        detail: 'The text carries no manifest or watermark, and no signed text in Utopia has this wording. Finding an excerpt takes about 12 words.',
      },
    ]
  }

  async function verifyMedia(file: File): Promise<VerifierResult[]> {
    const format = file.type || file.name.split('.').pop()?.toLowerCase() || 'application/octet-stream'
    const bytes = new Uint8Array(await file.arrayBuffer())
    let report: Report
    try {
      report = await engine({ bytes, format })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      if (message.includes('type is unsupported')) throw new Error(`This kind of file (${format}) is not supported.`)
      throw new Error(`The file could not be read: ${message}`)
    }
    if (report.store.validation_state === 'None') {
      return [{ id: 'none', tone: 'neutral', heading: 'No Content Credentials found', detail: 'The file carries no C2PA manifest. That says nothing about whether it is genuine.' }]
    }
    return [withConsents(result('embedded', report, 'file'), await checkConsents(report, { bytes, format }))]
  }

  return (input: VerifierInput) => (input.kind === 'text' ? verifyText(input.text) : verifyMedia(input.file))
}
