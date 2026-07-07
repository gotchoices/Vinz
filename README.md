# Vinz

> Vinz Clortho — The Keymaster.
> Threshold cryptography for the [Optimystic](https://github.com/gotchoices) / Sereus ecosystem.

TODO: Generate tickets for docs/review.html items

Vinz implements Distributed Key Generation (DKG) using Feldman's Verifiable Secret Sharing over secp256k1. A group of participants collaboratively generates a shared public key — no single participant ever holds the corresponding private key. A configurable threshold of participants can later cooperate to reconstruct the key or perform cryptographic operations.

## Packages

| Package | Description | Published As |
|---|---|---|
| [vinz](packages/vinz/) | Core threshold cryptography library | `@gotchoices/vinz` |

## Prerequisites

- Node.js 18+
- Yarn 4 (Corepack: `corepack enable`)

## Setup

```sh
yarn install
```

## Build

```sh
yarn build
```

## Test

```sh
yarn test
```

## Documentation

- [Architecture & API Reference](docs/vinz.md) — protocol phases, state model, cryptographic foundation, full API surface

## Repository Structure

```
packages/
  vinz/             Core library (src/, test/, dist/)
docs/
  vinz.md           Architecture documentation
tickets/            Ticket tracking (tess)
```

## License

MIT
