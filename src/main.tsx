import { StrictMode, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { C2paManifest } from 'c2pa-react-component'
import { createCAWGManifest, setTrustRegistryQueryFn, Verifier } from 'c2pa-react-cawg-component'
import type { DisclosureLevel, VerificationOutcome } from 'c2pa-react-component-types'
import '@xyflow/react/dist/style.css'
import 'c2pa-react-component/style.css'
import 'c2pa-react-cawg-component/style.css'
import './style.css'
import { createConsentChecker } from './consents'
import { createDelegationChecker } from './delegations'
import { runConsentEngine, runEngine, runEvidenceEngine, runRawEngine } from './engine'
import { lookup } from './lookup'
import { checkPerson } from './person'
import { sources } from './sources'
import { createVerifier } from './verify'

const verify = createVerifier(runEngine, lookup, createConsentChecker(runConsentEngine), createDelegationChecker(runRawEngine, (signed) => checkPerson(signed, sources, runEvidenceEngine)))
const plugins = [createCAWGManifest({ showCredentials: true })]

/** Registries that don't allow browser requests, and where this origin forwards them (see vite.config.ts). */
const FORWARDED: Record<string, string> = { 'https://performers-registry.utopia-world.dev': '/trust-registry/performers' }

function registryEndpoint(uri: string): string {
  const url = new URL(uri)
  const path = FORWARDED[url.origin]
  return path ? path + url.pathname : uri
}

// Asks the TRQP registry a credential names. Any other registry has to allow browser requests.
setTrustRegistryQueryFn(async ({ entityId, action, resource, authorityId, trqpAuthorizationUri }) => {
  if (!trqpAuthorizationUri) throw new Error('No trust registry endpoint in this credential')
  const response = await fetch(registryEndpoint(trqpAuthorizationUri), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ entity_id: entityId, authority_id: authorityId, action, resource }),
  })
  if (!response.ok) throw new Error(`Trust registry responded ${response.status}`)
  return response.json()
})

const LEVELS: [DisclosureLevel, string][] = [
  [1, 'Icon'],
  [2, 'Summary'],
  [3, 'Provenance'],
  [4, 'Everything'],
]

function Outcome({ outcome }: { outcome: VerificationOutcome }) {
  const [level, setLevel] = useState<DisclosureLevel>(2)
  return (
    <>
      <label className="detail">
        Detail
        <select value={level} onChange={(event) => setLevel(Number(event.target.value) as DisclosureLevel)}>
          {LEVELS.map(([value, name]) => (
            <option key={value} value={value}>{name}</option>
          ))}
        </select>
      </label>
      <C2paManifest
        manifest={outcome}
        level={level}
        plugin={plugins}
        className={level === 2 ? 'c2pa-card--fluid' : undefined}
        onViewMore={() => setLevel(level === 1 ? 2 : 3)}
      />
    </>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <main>
      <h1>Utopia Verifier</h1>
      <p className="intro">Check who signed a text or a media file, and whether it has changed since.</p>
      <Verifier
        verify={verify}
        renderOutcome={(outcome) => <Outcome outcome={outcome} />}
        accept="image/*,video/*,audio/*,application/pdf,.c2pa,.dng,.heic,.heif,.avif,.jxl"
        textNote="If the text carries no manifest or watermark, it is sent to the Utopia lookup service to find signed texts with the same wording."
        mediaNote="The file is checked in your browser and is not uploaded. If it holds consents, the registry they name is asked whether they still stand. If it names a person by a card or certificate, its issuer’s revocation lists are read."
      />
    </main>
  </StrictMode>,
)
