// Runs the real engine. The signed files come from the public-testfiles checkout beside this repo.
import { readFileSync } from 'node:fs'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import init, { verify, verify_detached } from './wasm/verifier.js'
import type { Engine } from './engine'
import type { Lookup } from './lookup'
import { createVerifier } from './verify'
import { verifyWithLists } from './trustlist'
import { findWatermarks } from './watermark'

const FILES = new URL('../../public-testfiles/', import.meta.url)
const read = (path: string) => readFileSync(new URL(path, FILES))
const fixture = (name: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${name}`, import.meta.url)))
const trustPem = readFileSync(new URL('../public/trust/c2pa-trust-list.pem', import.meta.url), 'utf8')

const engine: Engine = ({ bytes, format, manifest }) =>
  manifest ? verify_detached(manifest, bytes, format, { trustPem }) : verify(bytes, format, { trustPem })

const ID = '80b9a3b5-c850-416f-b190-d725b0a6e674'
const URN = `urn:c2pa:${ID}`
const article = new TextDecoder().decode(fixture('article.txt'))

function fakeLookup(over: Partial<Lookup> = {}) {
  return {
    manifest: vi.fn(async (id: string) => (id === URN ? fixture('article.c2pa') : undefined)),
    original: vi.fn(async (id: string) => (id === URN ? fixture('article.txt') : undefined)),
    byExcerpt: vi.fn(async () => []),
    ...over,
  } satisfies Lookup
}

/** VSRMark v1's repeated encoding, as the Newspaper writes it. */
function watermark(secret: string, carrier: string) {
  const payload = Buffer.from(secret)
  const block = Buffer.concat([Buffer.from('VSR1\x01'), Buffer.from([payload.length >> 8, payload.length & 255]), payload, Buffer.alloc(4)])
  let crc = 0xffffffff
  for (const byte of block.subarray(0, -4)) {
    crc ^= byte
    for (let i = 0; i < 8; i++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1
  }
  block.writeUInt32BE((crc ^ 0xffffffff) >>> 0, block.length - 4)
  const selector = (b: number) => String.fromCodePoint(b < 16 ? 0xfe00 + b : 0xe0100 + b - 16)
  return [...carrier].map((char, i) => char + selector(block[i % block.length])).join('')
}

const media = (path: string, type: string) => ({ kind: 'media' as const, file: new File([new Uint8Array(read(path))], path.split('/').pop()!, { type }) })

beforeAll(() => init({ module_or_path: readFileSync(new URL('./wasm/verifier_bg.wasm', import.meta.url)) }))

describe('text with an embedded manifest', () => {
  const run = (path: string, change = (s: string) => s) => {
    const lookup = fakeLookup()
    return { lookup, results: createVerifier(engine, lookup)({ kind: 'text', text: change(read(path).toString('utf8')) }) }
  }

  it('is checked without asking the lookup service', async () => {
    const { lookup, results } = run('2.5/text/good/txt/cogproof-20261029-CA.txt')
    const [result] = await results
    expect(result.tone).not.toBe('bad')
    expect(result.outcome?.manifestStore?.validation_state).toBe('Valid')
    expect(lookup.byExcerpt).not.toHaveBeenCalled()
  })

  it('is reported as changed after an edit', async () => {
    const [result] = await run('2.5/text/bad/txt/cogproof-20261029-E-dat-CA.txt').results
    expect(result.heading).toBe('Changed or tampered with')
  })
})

describe('structured text', () => {
  const check = async (text: string) => (await createVerifier(engine, fakeLookup())({ kind: 'text', text }))[0].heading
  const example = (name: string) => readFileSync(new URL(`../examples/text/${name}`, import.meta.url), 'utf8')
  const intact = 'Unchanged, but the signer isn’t trusted'
  const changed = 'Changed or tampered with'

  it.each(['embedded-valid.md', 'embedded-valid-2664.md'])('accepts %s and notices an edit', async (name) => {
    expect(await check(example(name))).toBe(intact)
    expect(await check(example(name).replace('edited.', 'Edited.'))).toBe(changed)
    expect(await check(example(name).replace('title:', 'Title:'))).toBe(changed)
  })

  it('protects the comment around the manifest in the specs-core#2664 layout', async () => {
    const text = example('embedded-valid-2664.md')
    expect(await check(text.replace('# -----BEGIN', '% -----BEGIN'))).toBe(changed)
    expect(await check(text.replace('END C2PA MANIFEST-----\n', 'END C2PA MANIFEST----- hidden\n'))).toBe(changed)
  })
})

describe('watermarked text', () => {
  it('finds the manifest in an excerpt and matches it to the original', async () => {
    const lookup = fakeLookup()
    const text = [...watermark(ID, article)].slice(40, 330).join('')
    const [result] = await createVerifier(engine, lookup)({ kind: 'text', text })
    expect(lookup.byExcerpt).not.toHaveBeenCalled()
    expect(result.detail).toContain('exact excerpt')
    // Signed with a test certificate, from before Utopia's own.
    expect(result.heading).toBe('Unchanged, but the signer isn’t trusted')
  })

  it('says when the wording was changed', async () => {
    const text = watermark(ID, article.replace('midnight', 'noon'))
    const [result] = await createVerifier(engine, fakeLookup())({ kind: 'text', text })
    expect(result.heading).toBe('Your text differs from the signed original')
  })

  it('reports an original that does not match its manifest', async () => {
    const lookup = fakeLookup({ original: async () => new TextEncoder().encode(article.replace('midnight', 'noon')) })
    const [result] = await createVerifier(engine, lookup)({ kind: 'text', text: watermark(ID, article.replace('midnight', 'noon')) })
    expect(result.heading).toBe('Changed or tampered with')
  })

  it('refuses a manifest other than the one named', async () => {
    const other = '00000000-0000-4000-8000-000000000000'
    const lookup = fakeLookup({ manifest: async () => fixture('article.c2pa'), original: async () => fixture('article.txt') })
    const [result] = await createVerifier(engine, lookup)({ kind: 'text', text: watermark(other, article) })
    expect(result.heading).toBe('Wrong manifest')
    expect(result.outcome).toBeUndefined()
  })

  it('ignores a damaged watermark', () => {
    expect(findWatermarks(watermark(ID, article))).toEqual([ID])
    expect(findWatermarks([...watermark(ID, article)].slice(0, 60).join(''))).toEqual([])
  })
})

describe('unmarked text', () => {
  it('is looked up by its wording', async () => {
    const lookup = fakeLookup({ byExcerpt: async () => [{ manifestId: URN, similarityScore: 100 }] })
    const [result] = await createVerifier(engine, lookup)({ kind: 'text', text: article })
    expect(result.detail).toContain('whole signed original')
  })

  it('says so when nothing is found', async () => {
    const [result] = await createVerifier(engine, fakeLookup())({ kind: 'text', text: 'Nobody signed this.' })
    expect(result).toMatchObject({ tone: 'neutral', heading: 'No Content Credentials found' })
  })
})

describe('media', () => {
  const run = (path: string, type: string) => createVerifier(engine, fakeLookup())(media(path, type))

  it.each([
    ['2.4/video/good/mp4/cogproof-20261029-CA.mp4', 'video/mp4'],
    ['2.4/image/good/png/cogproof-20261029-CA.png', 'image/png'],
    ['2.4/audio/good/mp3/cogproof-20261029-CA.mp3', 'audio/mpeg'],
  ])('accepts %s', async (path, type) => {
    const [result] = await run(path, type)
    expect(result.tone).not.toBe('bad')
    expect(result.outcome?.manifestStore?.activeManifest).toBeTruthy()
  })

  it('reports a changed video', async () => {
    const [result] = await run('2.4/video/bad/mp4/cogproof-20261029-E-dat-CA.mp4', 'video/mp4')
    expect(result.heading).toBe('Changed or tampered with')
  })

  it('explains an unsupported file', async () => {
    const file = new File(['x'], 'x.xyz')
    await expect(createVerifier(engine, fakeLookup())({ kind: 'media', file })).rejects.toThrow('not supported')
  })
})

describe('a signer whose certificate is only for C2PA', () => {
  const run = async (c2pa: string, utopia: string, change = (bytes: Uint8Array) => bytes) => {
    const lists: Engine = ({ bytes, format }) => verifyWithLists((trustPem) => verify(bytes, format, { trustPem }), { c2pa, utopia })
    const file = new File([change(fixture('listed-signer.jpg')) as BlobPart], 'x.jpg', { type: 'image/jpeg' })
    return (await createVerifier(lists, fakeLookup())({ kind: 'media', file }))[0]
  }
  const root = new TextDecoder().decode(fixture('listed-signer-root.pem'))

  it('is trusted through the list its authority is on, and no other', async () => {
    expect((await run(trustPem + root, '')).heading).toBe('Verified')
    expect(await run(trustPem, root)).toMatchObject({ tone: 'good', heading: 'Verified in Utopia' })
    expect((await run(trustPem, '')).heading).toBe('Unchanged, but the signer isn’t trusted')
  })

  it('doesn’t make up for a changed file', async () => {
    const last = (bytes: Uint8Array) => bytes.with(-3, bytes.at(-3)! ^ 1)
    expect((await run(trustPem, root, last)).heading).toBe('Changed or tampered with')
  })
})
