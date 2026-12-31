# Example files

Paste a file from `text/` into the **Text** option, or choose one from `media/` in the **Media** option.

The invisible characters in a text file carry its manifest or watermark, so copy the whole file. On a Mac:

```bash
LC_CTYPE=UTF-8 pbcopy < examples/text/embedded-valid.txt
```

## Text

| File | What it shows | Result |
| --- | --- | --- |
| `text/embedded-valid.txt` | The manifest is inside the text | Unchanged, but the signer isn’t trusted |
| `text/embedded-valid.md` | The same, in Markdown front matter | Unchanged, but the signer isn’t trusted |
| `text/embedded-valid-2664.md` | Markdown again, in the layout proposed in specs-core#2664 | Unchanged, but the signer isn’t trusted |
| `text/embedded-changed-2664.md` | That layout, edited after signing | Changed or tampered with |
| `text/embedded-changed.txt` | Edited after signing | Changed or tampered with |
| `text/article-watermarked.txt` | A watermark points to the manifest of a Utopia Newspaper article | Unchanged, but the signer isn’t trusted |
| `text/article-excerpt.txt` | Only part of that article; the watermark still works | Unchanged, but the signer isn’t trusted |
| `text/article-edited.txt` | That article with one word changed, watermark kept | Your text differs from the signed original |
| `text/article-no-watermark.txt` | That article with no watermark; found by its wording | Unchanged, but the signer isn’t trusted |
| `text/unsigned.txt` | Never signed | No Content Credentials found |

## Media

| File | What it shows | Result |
| --- | --- | --- |
| `media/image-valid.png` | Edited image with two ingredients | Unchanged, but the signer isn’t trusted |
| `media/image-changed.jpg` | Pixels changed after signing | Changed or tampered with |
| `media/image-bad-signature.png` | The signature itself is damaged | Changed or tampered with |
| `media/photoshop-ingredients.jpg` | Adobe Firefly image edited in Photoshop | Unchanged, but the signer isn’t trusted |
| `media/cawg-certificate.jpg` | CAWG identity from an X.509 certificate | Unchanged, but the signer isn’t trusted |
| `media/cawg-credential.jpg` | CAWG identity from a verifiable credential | Unchanged, but the signer isn’t trusted |
| `media/video-valid.mp4` | Signed video | Unchanged, but the signer isn’t trusted |
| `media/video-changed.mp4` | Video changed after signing | Changed or tampered with |
| `media/audio-valid.mp3` | Signed audio | Unchanged, but the signer isn’t trusted |
| `media/document-valid.pdf` | Signed PDF | Unchanged, but the signer isn’t trusted |
| `media/unsigned.jpg` | No Content Credentials | No Content Credentials found |

## Signed by an agent

| File | What it shows | Result |
| --- | --- | --- |
| `media/agent-signed.jpg` | An AI agent signed for a person who gave it permission. The service that says so was made up for this file, so the page doesn't trust it, and the permission is not confirmed | Unchanged, but the signer isn’t trusted |

## Consent and registries

Choose these in the **Media** option too. The details are under **More Info** in the CAWG card, and in the text boxes.

| File | What it shows | Result |
| --- | --- | --- |
| `media/consent-people.jpg` | Two people consent to be in a photo, one with a CAWG certificate and one with an identity card, and a link to the consent registry's record | Unchanged, but the signer isn’t trusted |
| `media/consent-license.jpg` | The rights holder licenses their own photo under Creative Commons | Unchanged, but the signer isn’t trusted |
| `media/consent-guild.jpg` | A performer consents under a guild's rules, with a place in the guild's status list. The guild's live trust registry doesn't know who asked, so the consent is not valid | Unchanged, but the signer isn’t trusted |
| `media/consent-altered.jpg` | That license, changed after it was signed. The consent is not valid | Unchanged, but the signer isn’t trusted |
| `media/consent-other-photo.jpg` | That license, copied into another photo. The consent is not valid | Unchanged, but the signer isn’t trusted |
| `media/registry-film.mp4` | A video linked to its entry in a film registry | Unchanged, but the signer isn’t trusted |
| `media/trust-registry-authorized.jpg` | The signer names a trust registry, and that registry says yes | Unchanged, but the signer isn’t trusted |
| `media/trust-registry-refused.jpg` | The same registry says no | Unchanged, but the signer isn’t trusted |

- The two `trust-registry-` files ask the live Utopia Performers Registry each time.
- The people are invented, and the registry links in the other files don't lead to real entries.
- The result in the table is about the file. Each consent has its own result, in the CAWG card and the text boxes.
- `consent-people.jpg` and `consent-license.jpg` show "Not fully confirmed": their signatures are good and they are for
  this file, but the example certificates, identity card and registry are made up, so the page doesn't trust them.
- A trust registry's yes is about the organization the file names. The verifier doesn't check that the signer is that
  organization.

## Reading the results

- None of these shows "Verified" or "Verified in Utopia". The files are signed with test certificates that are on neither
  C2PA's trust list nor Utopia's. The article is from before the Newspaper had its certificate from Utopia.
- The four `article-` files need the Utopia lookup service.
- Markdown can be signed two ways: the published C2PA 2.4 layout, and the one proposed in c2pa-org/specs-core#2664
  (the `-2664` files), which also protects the comment around the manifest. The verifier accepts both.

`src/examples.test.ts` checks every row above, with a stand-in for the lookup service.

## Sources

- `article-*`: a published Utopia Newspaper article. The watermarked copies were made for this folder.
- `photoshop-ingredients.jpg`, `cawg-certificate.jpg`, `unsigned.jpg`: [c2pa-rs](https://github.com/contentauth/c2pa-rs)
  test fixtures, © Adobe, MIT or Apache-2.0.
- `cawg-credential.jpg`: made by the `vcb_sample` example in `cawg-viewer-diff`.
- `consent-*`, `registry-*`, `trust-registry-*`: made by [`make/`](make/src/main.rs) (`cargo run` there makes them again),
  with `make/cards.json` from [`make/cards.mjs`](make/cards.mjs),
  from a NASA photo of Earth and a CogProof video.
- `unsigned.txt`: written for this folder.
- Everything else: CogProof files from [public-testfiles](https://github.com/c2pa-org/public-testfiles), CC BY-SA 4.0.
