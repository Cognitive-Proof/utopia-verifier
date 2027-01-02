// What the page trusts to prove a person's name, and where it asks. A file can't add to it.
import { CARD_ISSUERS } from './consents'
import type { Obj, Sources } from './person'

const CITIZENS = 'did:web:citizens.utopia-world.dev'
/** Where the Citizenship Office publishes its status lists, and beside them the date of each revocation. */
const LISTS = /^https:\/\/citizens\.utopia-world\.dev\/status\/[\w-]+(\/dates\/\d+)?$/
/** The Utopia CA's revocation lists, of people's certificates and of its own. It doesn't allow browser requests, so they are forwarded. */
const CRLS = ['/crls/utopia/crl', '/crls/utopia/root.crl']
/** These services sleep when unused, and take a while to wake up. */
const TIMEOUT = 25_000

/** Always asked anew: an old answer could hide a revocation. */
const ask = (url: string) => fetch(url, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', signal: AbortSignal.timeout(TIMEOUT) })

async function json(url: string): Promise<Obj | null | undefined> {
  try {
    const response = await ask(url)
    if (response.status === 404) return null
    const answer: unknown = response.ok ? await response.json() : undefined
    return typeof answer === 'object' && answer !== null && !Array.isArray(answer) ? (answer as Obj) : undefined
  } catch {
    return undefined
  }
}

async function crl(url: string): Promise<string[]> {
  try {
    const response = await ask(url)
    if (!response.ok) return []
    const bytes = new Uint8Array(await response.arrayBuffer())
    let text = ''
    for (const byte of bytes) text += String.fromCharCode(byte)
    // The engine leaves out what isn't a revocation list
    return [btoa(text)]
  } catch {
    return []
  }
}

export const sources: Sources = {
  cards: {
    CitizenCardCredential: {
      schema: 'citizenCard',
      name: ['given_name', 'family_name'],
      provider: { id: 'https://citizens.utopia-world.dev', name: 'Utopia Citizenship Office' },
      issuers: [CITIZENS],
      async contexts() {
        const { context, contextFile } = CARD_ISSUERS[CITIZENS]
        const content = await json(import.meta.env.BASE_URL + contextFile)
        if (!content) throw new Error(`could not load ${contextFile}`)
        return { [context]: content }
      },
    },
  },
  async didDocument(did) {
    const document = Object.hasOwn(CARD_ISSUERS, did) ? await json(CARD_ISSUERS[did].document) : undefined
    return document?.id === did ? document : undefined
  },
  list: async (url) => (LISTS.test(url) ? json(url) : undefined),
  crls: async () => (await Promise.all(CRLS.map(crl))).flat(),
  now: Date.now,
}
