// Makes cards.json: Robin's identity card and its status lists, signed with Utopia World's own kit.
//
//   node cards.mjs ../../../utopia-didcomm-kit
//
// Test data only: the issuer's key is made here and thrown away, so the page doesn't trust this card.
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const kit = path.resolve(process.argv[2] ?? '../../../utopia-didcomm-kit')
const load = (file) => import(pathToFileURL(path.join(kit, 'dist', file)))
const { signCredential, signPublicCredential, deriveCredential, verifyCredential } = await load('credentials.js')
const { createDocumentLoader, VC_V2 } = await load('documents.js')
const { loadIdentity } = await load('identity.js')
const { createStatusList } = await load('status-list.js')

const DID = 'did:web:citizens.utopia-world.dev'
const LIST = 'https://citizens.utopia-world.dev/status/1'
const CONTEXT = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
const HOLDER_SEED = 7
const INDEX = 7

const context = JSON.parse(readFileSync(new URL('../../public/trust/CitizenCard-v1.jsonld', import.meta.url), 'utf8'))
const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const office = await loadIdentity('https://unused.example', { did: DID, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) })
const documentLoader = createDocumentLoader({ contexts: { [CONTEXT]: context }, didDocuments: { [DID]: office.didDocument }, resolveDidWeb: false })

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
function didKey(seed) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)])
  const { x } = createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })).export({ format: 'jwk' })
  let n = BigInt(`0x${Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(x, 'base64url')]).toString('hex')}`)
  let out = ''
  for (; n > 0n; n /= 58n) out = BASE58[Number(n % 58n)] + out
  return `did:key:z${out}`
}

const signed = await signCredential(
  {
    '@context': [VC_V2, CONTEXT],
    type: ['VerifiableCredential', 'CitizenCardCredential'],
    issuer: DID,
    validFrom: '2026-01-01T00:00:00Z',
    validUntil: '2036-01-01T00:00:00Z',
    credentialStatus: { id: `${LIST}#${INDEX}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: `${INDEX}`, statusListCredential: LIST },
    credentialSubject: { id: didKey(HOLDER_SEED), citizen_number: 'UT-TEST-7', given_name: 'Robin', family_name: 'Receiver', issuing_country: 'UT' },
  },
  { signer: office.signer, documentLoader },
)
const credential = await deriveCredential(signed, ['/credentialSubject/given_name', '/credentialSubject/family_name'], documentLoader)

/** A list as the kit publishes it, with its own encoding, but without an end: the kit's last a day. */
async function list(revoked, end) {
  const db = { collection: () => ({ find: () => ({ toArray: async () => revoked.map((index) => ({ index })) }) }) }
  const sign = async ({ validUntil, ...rest }) =>
    signPublicCredential({ ...rest, validFrom: '2026-01-01T00:00:00Z', ...(end && { validUntil: end }) }, { signer: office.signer, documentLoader })
  const made = await createStatusList({ db, issuer: DID, url: LIST, sign }).credential()
  const checked = await verifyCredential(made, documentLoader)
  if (!checked.verified) throw new Error(checked.error)
  return made
}

const checked = await verifyCredential(credential, documentLoader)
if (!checked.verified) throw new Error(checked.error)
const out = {
  holderSeed: HOLDER_SEED,
  credential,
  issuer: office.didDocument,
  listUrl: LIST,
  good: await list([]),
  revoked: await list([INDEX]),
  outOfDate: await list([], '2026-01-02T00:00:00Z'),
}
writeFileSync(new URL('cards.json', import.meta.url), `${JSON.stringify(out, null, 2)}\n`)
