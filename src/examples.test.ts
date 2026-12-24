// Keeps examples/README.md honest: every example must give the result listed there.
import { readdirSync, readFileSync } from 'node:fs'
import { beforeAll, expect, it } from 'vitest'
import init, { verify, verify_detached } from './wasm/verifier.js'
import type { Lookup } from './lookup'
import { getDisplayedFields } from 'c2pa-react-cawg-component'
import { createVerifier } from './verify'

const root = new URL('../', import.meta.url)
const read = (path: string) => new Uint8Array(readFileSync(new URL(path, root)))
const trustPem = new TextDecoder().decode(read('public/trust/c2pa-trust-list.pem'))
const article = new TextDecoder().decode(read('src/fixtures/article.txt'))
const URN = 'urn:c2pa:80b9a3b5-c850-416f-b190-d725b0a6e674'

/** Stands in for the live service, which holds the same article. */
const lookup: Lookup = {
  manifest: async (id) => (id === URN ? read('src/fixtures/article.c2pa') : undefined),
  original: async (id) => (id === URN ? read('src/fixtures/article.txt') : undefined),
  byExcerpt: async (text) => (text === article ? [{ manifestId: URN, similarityScore: 100 }] : []),
}
const run = createVerifier(
  ({ bytes, format, manifest }) => (manifest ? verify_detached(manifest, bytes, format, { trustPem }) : verify(bytes, format, { trustPem })),
  lookup,
)

const TYPES: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', mp4: 'video/mp4', mp3: 'audio/mpeg', pdf: 'application/pdf' }
const listed = [...readFileSync(new URL('examples/README.md', root), 'utf8').matchAll(/^\| `((?:text|media)\/[^`]+)` \|.*\| ([^|]+) \|$/gm)].map(
  ([, path, heading]) => [path, heading] as const,
)

beforeAll(() => init({ module_or_path: read('src/wasm/verifier_bg.wasm') }))

it('lists every example', () => {
  const files = ['text', 'media'].flatMap((dir) => readdirSync(new URL(`examples/${dir}`, root)).filter((f) => !f.startsWith('.')).map((f) => `${dir}/${f}`))
  expect(listed.map(([path]) => path).sort()).toEqual(files.sort())
})

it.each(listed)('%s: %s', async (path, heading) => {
  const bytes = read(`examples/${path}`)
  const [result] = await run(
    path.startsWith('text/')
      ? { kind: 'text', text: new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes) }
      : { kind: 'media', file: new File([bytes], path, { type: TYPES[path.split('.').pop()!] }) },
  )
  expect(result.heading).toBe(heading)
})

it.each([
  ['consent-people.jpg', 'Consent 1', 'Signed with: CAWG certificate'],
  ['consent-people.jpg', 'Consent 2', 'Name: Robin Receiver'],
  ['consent-people.jpg', 'Registry entries', 'https://consent-registry.example/m/8Qw3'],
  ['consent-license.jpg', 'Consent', 'License: CC-BY-4.0'],
  ['registry-film.mp4', 'Registry entries', 'https://film-registry.utopia-world.dev/f/7Kq3xZpQ2m'],
])('%s shows %s', async (name, label, text) => {
  const file = new File([read(`examples/media/${name}`)], name, { type: TYPES[name.split('.').pop()!] })
  const [result] = await run({ kind: 'media', file })
  const [active] = getDisplayedFields(result.outcome!)
  expect(active.cawg.find((field) => field.label === label)?.value).toContain(text)
})

it.each([
  ['trust-registry-authorized.jpg', 'did:web:autra.utopia-world.dev'],
  ['trust-registry-refused.jpg', 'did:web:studio.example'],
])('%s names the trust registry to ask about %s', async (name, entity) => {
  const [result] = await run({ kind: 'media', file: new File([read(`examples/media/${name}`)], name, { type: 'image/jpeg' }) })
  expect(getDisplayedFields(result.outcome!)[0].trustRegistries).toMatchObject([{ entity_id: entity }])
})
