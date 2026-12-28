// Utopia's soft-binding repository. The browser asks it directly: it limits how much each address may ask, so through a
// server of ours all visitors would share one limit.
const BASE = `${import.meta.env.VITE_LOOKUP_URL ?? 'https://lookup.utopia-world.dev'}/v1`
const EXCERPT_ALG = 'com.cognitiveproof.excerpt.v1'

export interface Match {
  manifestId: string
  similarityScore?: number
}

async function request(path: string, init?: RequestInit): Promise<Response | undefined> {
  const response = await fetch(BASE + path, init).catch(() => {
    throw new Error('Could not reach the Utopia lookup service. Try again in a moment.')
  })
  if (response.status === 404) return undefined
  if (response.status === 429) throw new Error('The Utopia lookup service is busy. Try again in a few minutes.')
  if (!response.ok) throw new Error(`The Utopia lookup service answered with an error (${response.status}).`)
  return response
}

const bytes = async (path: string) => {
  const response = await request(path)
  return response && new Uint8Array(await response.arrayBuffer())
}

export const lookup = {
  manifest: (id: string) => bytes(`/manifests/${encodeURIComponent(id)}`),
  original: (id: string) => bytes(`/originals/${encodeURIComponent(id)}`),
  /** Signed texts that contain this wording, best first. Sends the text to the service. */
  async byExcerpt(text: string): Promise<Match[]> {
    const response = await request(`/matches/byContent?alg=${EXCERPT_ALG}`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain; charset=utf-8' },
      body: text,
    })
    const { matches = [] } = response ? ((await response.json()) as { matches?: Match[] }) : {}
    return matches.toSorted((a, b) => (b.similarityScore ?? 0) - (a.similarityScore ?? 0))
  },
}

export type Lookup = typeof lookup
