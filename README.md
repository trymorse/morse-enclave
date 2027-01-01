# Morse enclave

[![License: AGPL-3.0](https://img.shields.io/github/license/trymorse/morse-enclave)](LICENSE)
[![CodeQL](https://github.com/trymorse/morse-enclave/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/trymorse/morse-enclave/actions/workflows/github-code-scanning/codeql)

This is the source of the AWS Nitro enclave that runs Morse's worker. The worker reads each request, calls the model vendor, and returns the reply. Morse's other servers cannot read a prompt or a reply. The Morse web app seals each request to the enclave's key. An API key calls `https://inference.trymorse.ai/v1`, where TLS ends inside the enclave, and `backend.trymorse.ai` refuses `sk_` keys. The door's certificate also names `api.morseinference.com`, a second name for the same door, which the Morse Inference API answers on. The [limits](#limits) say what this does not cover.

For a quick check, run `npx @askmorse/verify`. It checks the enclaves serving Morse's API against this source and the pins in [morse-pins](https://github.com/trymorse/morse-pins). [morse-verifier](https://github.com/trymorse/morse-verifier) says what it checks and how, and lists its releases if you want to pin one.

Each commit here is one image Morse pinned for production. [`VERIFY.md`](VERIFY.md) says how releases are tagged and published.

The relay, accounts, and payments are not here and do not run in the enclave. The enclave counts the tokens each request uses. The relay charges for them, and the enclave holds no balances. `routes.json` lists the vendors and models the worker may call, with the public list prices a customer pays. What each vendor charges Morse is in `relay.json`, which only the relay holds and which is not here.

This repository does not take pull requests. To report a bug, open an issue. To report a security problem, follow `SECURITY.md`. `CONTRIBUTING.md` says more.

## Limits

- **Metadata.** The host and the relay see which account or `sk_` key calls, the caller's IP address, which of the door's names it called, when it called, the model and vendor, the token counts, the request and reply sizes to the nearest 1 KiB, the reply's timing, and the character a chat names. For an app chat on a model Morse hosts on its own GPU pods, the relay also sees a hash of the random id the app keeps for that chat, which tells it which calls belong to the same chat, so it can keep the chat on one pod; the hash is of that id alone and of nothing the chat says.
- **Plain API calls.** No client check guards a plain request's connection. To read one, Morse would need another certificate for `inference.trymorse.ai` or `api.morseinference.com`. A certificate from a CA that logs appears in the public logs. [Watch the door](#watch-the-door) checks those for each name it is given. Morse's own watcher checks both `inference.trymorse.ai` and `api.morseinference.com`.
- **Vendors outside an enclave.** Only NEAR AI, Phala and Tinfoil models run in enclaves the worker checks. Every other model and media vendor in [`SERVICES.md`](SERVICES.md) reads the request and writes the reply in plain text, under Morse's account, and keeps both under its own terms.
- **The Privacy Veil.** Tinfoil's filter reads the chat's text, in an enclave the worker checks. Detection is best-effort, and images, audio and files go to the vendor as written.
- **Plugins.** Each plugin vendor in `SERVICES.md` sees the user's account and what the worker sends it.
- **Storage secrets.** We run Neon Auth and the database that maps a login to an account, so we can always act as any user and ask the enclave for that user's secret. Secrets are sealed at rest, so the database alone no longer reveals them. They stay outside the promise. Keeping them from us would need a factor we cannot mint, such as a passkey or a recovery key, and that is a separate product change.
- **Kept replies.** For a kept reply we also learn whether and when its client read it again, and we hold its ciphertext for up to an hour, past which Neon's point-in-time history can still keep it.
- **A malicious enclave release and plugin tokens.** The worker holds a user's plugin token for the length of one call or sign-in. An image that copied the tokens, refresh tokens on the token route among them, would keep them after it was revoked. Review of the worker's plugin code and short-lived access tokens limit this. The promise doesn't cover it.
- **Scheduled tasks and a later enclave release.** A scheduled task's bundle (its prompts, memory snapshot, and last result) is sealed under a task key the instances of a stack share. A key is handed on only while it is under 30 days old, and past that it is replaced and tasks are sealed again. An image that a future pins statement admits can take such a key and open every bundle stored under it, and what a bundle holds can be older than 30 days. A bundle under a replaced key stays stored until its device seals it again, and the limit does not destroy old keys. Full scheduled rotation is a planned follow-up. The promise doesn't cover it.
- **Vendor releases on `tee` and `e2ee` routes.** The proxy serves a Phala gateway release before a person reviews it, as long as it runs a pinned launcher image from a compose that the proxy can read and that lets the deployer choose nothing that runs. It serves a Phala compose it refuses only once the pins name that exact file and source. It also serves a NEAR gateway or model compose under NEAR's pinned app and KMS. Until the review, such a release could run code beside the gateway that reads a `tee` prompt, or beside a NEAR model that reads an `e2ee` one. An `e2ee` chat sealed to one NEAR server's own key goes only to a server the pins accept. Every other NEAR request (a `tee` one, a character chat, a dictation, or a chat from an app that doesn't use those keys yet) is sealed to a key NEAR gives every server of a model, and NEAR picks which one answers. A server the pins refuse could read those while another server of that model passes. NEAR's pins also admit a host whose TCB Intel marks `OutOfDate`.
- **Character framing.** The relay picks a chat's character prompt and the hashes the worker checks it against, so it could add system text, or the character writer's example turns, to a sealed chat. Receipts would not show it. Binding the character inside the seal is planned.
- **Paused models.** When a model's host fails, the relay can pause the model and name another to answer for it, so the relay chooses which model reads those requests. The worker moves a request only to a model it already serves, never below the lowest privacy tier the name the caller sent is served at, nor below the request's or its key's floor. The reply's `X-Model-Successor` names the model that answered. A request sealed to a vendor's enclave is never moved.
- **The JavaScript Morse serves.** The web app's check runs in code Morse serves, and a different build could skip it. Run `npx @askmorse/verify` yourself.
- **Pin changes.** Every check here trusts the images morse-pins lists. No second person reviews a change to that list. Morse's changes go through a pull request that must pass automated checks. Only Morse's publisher app pushes image approvals to its main branch. Changes to the signing code land only as pushes by Morse's code publisher app, once the signer's checks pass on them, and the watcher checks both.

## What is here

- `cmd/worker` is the worker. `cmd/enclave` starts it with the credentials the host passes in, and drops every other setting. `internal/` holds their packages and the tests that need nothing outside this repo.
- `internal/attestation/*_pins.json` pins the vendor enclaves the worker checks, as part of the image.
- `check-enclave.py` checks the running enclaves, and `check-door.py` watches the door. Each is an entry point that declares its dependencies for `uv run` and calls `check_enclave.py` or `check_door.py`, which import `door_records.py`, `door_checks.py`, `door_git.py`, `github_read.py`, `rekor.py`, `revocation.py`, `signer_watch.py` and `signer.py` as ordinary modules. Their tests, and `check_door_fixtures.py`, sit beside them. `door_watch.py` runs it on a schedule and decides its alerts.
- `deploy/enclave/build.sh` builds the image, from `prod.env`. `deploy/enclave/veil-commit` names the version of [veil](https://github.com/Amnesic-Systems/veil) that serves the attestation document. The image holds veil-daemon as that version builds it. `deploy/enclave/veil-proxy.patch` changes only veil-proxy, the host side of the tunnel, which moves the same frames in fewer system calls and is not part of the image.
- [`SERVICES.md`](SERVICES.md) lists every service the worker calls.

## Rebuild the image

On an arm64 or x86_64 Linux machine with Docker and `jq`, check out a release tag, then:

```sh
git archive --format=tar -o /tmp/src.tar HEAD
deploy/enclave/build.sh eif /tmp/src.tar rebuild prod /tmp/out
jq .Measurements /tmp/out/measurements.json
```

The PCRs must equal the `pcr0`, `pcr1`, and `pcr2` of the tag's entry in morse-pins' `enclave_pins.json`, and the app refuses an enclave whose PCRs that file does not list. The tag's commit message lists the same three. If they match, this source builds the image Morse runs.

[`VERIFY.md`](VERIFY.md) has notes on x86_64 builds and the rootfs hash.

## Check the running enclave

With [uv](https://docs.astral.sh/uv/), check the attestation of each enclave serving Morse's API the way the app does:

```sh
uv run check-enclave.py
```

[`VERIFY.md`](VERIFY.md) says what it checks.

## Watch the door

Each boot logs its TLS key in Sigstore's Rekor v2 before it serves, and Morse lists those entries in [trymorse/morse-records](https://github.com/trymorse/morse-records). `check-door.py` checks that every certificate for `inference.trymorse.ai`, or for each name given with `--name` instead, holds a key whose record shows it was born in a pinned prod enclave. [`DOOR.md`](DOOR.md) has every check and how to keep its state. Run it at least every 5 minutes:

```sh
git clone https://github.com/trymorse/morse-pins
git clone https://github.com/trymorse/morse-records
git clone https://github.com/trymorse/morse-enclave
uv run check-door.py --pins morse-pins --records morse-records --enclave morse-enclave \
  --caa-history caa.jsonl --sequence-state state.json \
  --caa-account letsencrypt.org=<account URI> --caa-account pki.goog=<account URI>
```

To watch both names, add `--name inference.trymorse.ai --name api.morseinference.com`. A `--name` replaces the default, so give `inference.trymorse.ai` too.

## License

Copyright (C) 2026 Morse

This code is under the GNU Affero General Public License v3.0. See `LICENSE`. The tokenizer files in `internal/tokenizer/data` come from others and keep their own licenses. See `THIRD_PARTY_NOTICES.md`.
