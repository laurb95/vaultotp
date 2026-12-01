# Third-party notices

The browser bundle (`client/dist/app.js`) includes:

| Package | License | Copyright |
|---|---|---|
| [hash-wasm](https://github.com/Daninet/hash-wasm) (Argon2id) | MIT | Dani Biró |
| [jsQR](https://github.com/cozmo/jsQR) (QR decoding) | Apache-2.0 | Cosmo Wolfe |
| [zxcvbn-ts](https://github.com/zxcvbn-ts/zxcvbn) core, language-common, language-en (password strength; separate lazily loaded chunk) | MIT | zxcvbn-ts contributors; based on Dropbox zxcvbn |
| [EFF Large Wordlist](https://www.eff.org/dice) (`client/src/wordlist-eff.js`, passphrase generator) | CC BY 3.0 US | Electronic Frontier Foundation |

jsQR is distributed under the Apache License, Version 2.0
(<https://www.apache.org/licenses/LICENSE-2.0>); it is used unmodified.

The server depends on fastify, @fastify/cookie, @fastify/helmet,
@fastify/rate-limit, @fastify/static, @simplewebauthn/server and
better-sqlite3 (all MIT) and their transitive dependencies (MIT, ISC,
BSD-3-Clause, Apache-2.0, BlueOak-1.0.0, 0BSD). Full texts ship in
`node_modules/<package>/LICENSE` of every install.
