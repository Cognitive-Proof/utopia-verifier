// Makes src/fixtures/revocation-dates.json: dates of revocation signed as Utopia's offices sign, by an issuer made for the
// occasion, whose key is then thrown away. Needs ../utopia-didcomm-kit, built.
//   node scripts/revocation-dates.mjs
import { generateKeyPairSync } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

const kit = new URL('../../utopia-didcomm-kit/dist/', import.meta.url)
const { signPublicCredential } = await import(new URL('credentials.js', kit))
const { createDocumentLoader } = await import(new URL('documents.js', kit))
const { loadIdentity } = await import(new URL('identity.js', kit))

const CONTEXT = 'https://cawg.io/delegation/revocation-dates/v3'
const url = 'https://citizens.example/status/1'
const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const { did, didDocument, signer } = await loadIdentity('https://citizens.example', { privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) })
const documentLoader = createDocumentLoader({
  contexts: { [CONTEXT]: JSON.parse(readFileSync(new URL('../wasm/src/revocation-dates-v3.jsonld', import.meta.url), 'utf8')) },
  didDocuments: { [did]: didDocument },
  resolveDidWeb: false,
})
const document = await signPublicCredential(
  {
    '@context': ['https://www.w3.org/ns/credentials/v2', CONTEXT],
    id: `${url}/dates`,
    type: ['VerifiableCredential', 'RevocationDatesCredential'],
    issuer: did,
    validFrom: '2027-01-15T08:00:00Z',
    validUntil: '2027-01-16T08:00:00Z',
    credentialSubject: {
      id: url,
      type: 'RevocationDates',
      revocations: [
        { statusListIndex: '5', revokedAt: '2027-01-14T10:00:00Z' },
        { statusListIndex: '9', revokedAt: '2027-01-14T11:00:00Z', keyCompromised: true, compromisedSince: '2027-01-12T00:00:00Z' },
      ],
    },
  },
  { signer, documentLoader },
)
writeFileSync(new URL('../src/fixtures/revocation-dates.json', import.meta.url), `${JSON.stringify({ didDocument, document }, null, 2)}\n`)
