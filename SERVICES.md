# Services the enclave calls

The worker calls these services.

Model and media vendors that serve the developer API, and the Morse Chat app too:

- Abliteration, `api.abliteration.ai`
- Amazon Bedrock, `bedrock-runtime.us-east-2.amazonaws.com`
- DeepInfra, `api.deepinfra.com`
- Heabsy, `api.heabsy.com`
- Isoquant, `api.isoquant.ai`
- Lyber, `api.lyber.ai`
- Morph, `api.morphllm.com`
- NEAR AI, `cloud-api.near.ai`
- Novita AI, `api.novita.ai`
- Phala, `inference.phala.com`
- Relace, `models.relace.ai`
- Tinfoil, `inference.tinfoil.sh`
- Tinfoil's privacy filter, `pii-filter.tinfoil.sh`, which reads the text of a chat that asks for the Privacy Veil, over TLS pinned to the key its attested report binds
- Tinfoil's decision model, at `inference.tinfoil.sh`, which scores the prompt of an image or video asked of an uncensored model while the prompt check is on, and always the prompt of an image whose request asks for the check itself, as the Morse app's typed outfit does, and the words of a character shared to Community, or of a Community world, for anyone in it under 18, sealed to the key its attested report binds, and never sees an uploaded picture
- Wafer, `pass.wafer.ai`

Model and media vendors that only the Morse Chat app reaches. An API key cannot list or call their models:

- Anthropic, `api.anthropic.com`
- fal, `queue.fal.run`
- Google, `generativelanguage.googleapis.com`
- Meta, `api.meta.ai`
- OpenAI, `api.openai.com`
- Parallel, `api.parallel.ai`, for web searches, page reads and product searches
- Runware, `api.runware.ai`
- Any shop or image host a product's picture is hosted on, reached over https for the picture alone: the server reads it, shrinks it and hands it on, so the app never contacts that host
- SpicyAPI, `api.spicyapi.ai`, and Morse's own temporary video and reference storage, a Cloudflare R2 bucket at `<account>.r2.cloudflarestorage.com`, where the worker encrypts each reference picture before uploading it under a short-lived signed URL so neither Morse's relay nor the bucket can read it; SpicyAPI fetches the decrypted picture through the enclave's door under a 30-minute sealed ticket, and the worker deletes the ciphertext after image edits or refused submits while Morse's relay deletes video references when a task finishes (and sweeps any left behind by a crash); on video completion, the enclave also pulls the clip from SpicyAPI, encrypts it under a key only the requesting device holds, stores the ciphertext in the bucket until saved (at most 24 hours), and purges SpicyAPI's copy immediately
- xAI, `api.x.ai`

Lookup tools:

- Wikipedia, `en.wikipedia.org`
- Photon by komoot, `photon.komoot.io`
- MET Norway, `api.met.no`
- Frankfurter, `api.frankfurter.dev`
- CoinGecko, `api.coingecko.com` and `pro-api.coingecko.com`
- OpenAlex, `api.openalex.org`
- Brave Search, `api.search.brave.com`, and the image hosts Brave's place pictures are hosted on, reached over https for the picture alone: the enclave reads, shrinks and re-encodes them as scrubbed JPEGs, so the app never contacts those hosts
- Morse's own map storage, a Cloudflare R2 bucket at `<account>.r2.cloudflarestorage.com`, for the OpenStreetMap squares and fonts of the map a places reply draws, open place photos, and the place file and place-name index built from open Overture Maps data with OpenStreetMap opening hours. The app reads only squares, open photo keys and the first characters of a place name from it, sealed, and searches them on the device, so no search words reach the bucket or any vendor

Attestation checks for the NEAR AI, Phala and Tinfoil enclaves:

- NVIDIA's attestation service, `nras.attestation.nvidia.com`
- Intel's Provisioning Certification Service, for TDX collateral

Each plugin is the user's own account at its vendor. The worker calls the vendor's MCP server with the user's token, and sends the sign-in code and refresh token to the vendor's sign-in host. `plugins.catalog.json` (generated into `internal/plugins/servers_generated.go`) pins each one's hosts:

Notion, Todoist, Trello, Linear, Granola, Wix, Airtable, Atlassian, Sentry, Vercel, monday, Neon, PostHog, Apollo, Grafana, Stripe, PayPal, Cloudflare, Zapier, ClickUp, Webflow, Netlify, Attio, Calendly, Pipedream, Miro, Jam and Google Calendar.
