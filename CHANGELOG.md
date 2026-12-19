# Changelog

## [3.0.6](https://github.com/postalsys/certs/compare/v3.0.5...v3.0.6) (2026-12-19)


### Bug Fixes

* update dependencies ([82e869a](https://github.com/postalsys/certs/commit/82e869a09d5450385da20cfe0964e837ffb0fc5f))

## [3.0.5](https://github.com/postalsys/certs/compare/v3.0.4...v3.0.5) (2026-12-09)


### Bug Fixes

* update dependencies ([4b6f427](https://github.com/postalsys/certs/commit/4b6f42794a9045a09a9dd2d22024716b5cda6c65))

## [3.0.4](https://github.com/postalsys/certs/compare/v3.0.3...v3.0.4) (2026-12-02)


### Bug Fixes

* update dependencies ([0cc5e80](https://github.com/postalsys/certs/commit/0cc5e80bd7c4e74c36411e16d7eb2473000cfbc2))

## [3.0.3](https://github.com/postalsys/certs/compare/v3.0.2...v3.0.3) (2026-11-30)


### Bug Fixes

* update dependencies ([f6e7aee](https://github.com/postalsys/certs/commit/f6e7aeedddfb3d7daaf422063cf87ae612738b14))

## [3.0.2](https://github.com/postalsys/certs/compare/v3.0.1...v3.0.2) (2026-11-26)


### Bug Fixes

* update dependencies ([1101916](https://github.com/postalsys/certs/commit/1101916b79ac12b31250c8688529c5b119340e3c))

## [3.0.1](https://github.com/postalsys/certs/compare/v3.0.0...v3.0.1) (2026-11-20)


### Bug Fixes

* update dependencies ([63851f0](https://github.com/postalsys/certs/commit/63851f0833492e48f8570c4b2b770e9c8d31b5ea))

## [3.0.0](https://github.com/postalsys/certs/compare/v2.0.5...v3.0.0) (2026-11-15)


### ⚠ BREAKING CHANGES

* Node.js 22.19 or newer is required. undici 8 throws when it is loaded on Node 20.

### Bug Fixes

* require Node.js 22.19 and move to undici 8 ([5a676da](https://github.com/postalsys/certs/commit/5a676da65730390582e249f415dafb2c1db1f384))

## [2.0.5](https://github.com/postalsys/certs/compare/v2.0.4...v2.0.5) (2026-11-10)


### Bug Fixes

* update dependencies ([3020439](https://github.com/postalsys/certs/commit/302043964e71c8d883ed74fa695db51dec52e88a))

## [2.0.4](https://github.com/postalsys/certs/compare/v2.0.3...v2.0.4) (2026-11-04)


### Bug Fixes

* update dependencies ([2baaa53](https://github.com/postalsys/certs/commit/2baaa5363cc2ed8d53e20f12b9d27be72a9c5ccc))

## [2.0.3](https://github.com/postalsys/certs/compare/v2.0.2...v2.0.3) (2026-10-29)


### Bug Fixes

* update dependencies ([394c1d7](https://github.com/postalsys/certs/commit/394c1d747b03e5b14f2c7fb41b8fa2f13aaf5b8b))

## [2.0.2](https://github.com/postalsys/certs/compare/v2.0.1...v2.0.2) (2026-10-22)


### Bug Fixes

* update dependencies ([caa0a83](https://github.com/postalsys/certs/commit/caa0a83e8fd63d9723ca6197a842d38ee84de89a))

## [2.0.1](https://github.com/postalsys/certs/compare/v2.0.0...v2.0.1) (2026-10-21)


### Bug Fixes

* report why a first certificate order did not happen ([628158b](https://github.com/postalsys/certs/commit/628158b1442d2428056899838bd43ab2250325c3))

## [2.0.0](https://github.com/postalsys/certs/compare/v1.4.7...v2.0.0) (2026-10-19)


### ⚠ BREAKING CHANGES

* the package now has an exports map, so only the entry point, lib/* and package.json can be imported.

### Features

* migrate to TypeScript with ES module and CommonJS builds ([2cdc26f](https://github.com/postalsys/certs/commit/2cdc26f46b2331b35a41fd60370fba5809d64202))


### Bug Fixes

* parse ACME Link headers in linear time and match whole relation types ([2cdc26f](https://github.com/postalsys/certs/commit/2cdc26f46b2331b35a41fd60370fba5809d64202))
* refuse ACME challenge tokens outside the base64url alphabet ([2cdc26f](https://github.com/postalsys/certs/commit/2cdc26f46b2331b35a41fd60370fba5809d64202))
* report malformed ACME server responses as AcmeError instead of a TypeError ([2cdc26f](https://github.com/postalsys/certs/commit/2cdc26f46b2331b35a41fd60370fba5809d64202))

## [1.4.7](https://github.com/postalsys/certs/compare/v1.4.6...v1.4.7) (2026-10-19)


### Bug Fixes

* bump ioredfour to 2.0.0 ([42340d0](https://github.com/postalsys/certs/commit/42340d0125f28cf1c4b571f90810a2fb229d462d))

## [1.4.6](https://github.com/postalsys/certs/compare/v1.4.5...v1.4.6) (2026-10-18)


### Bug Fixes

* bump joi to 18.3.0 and undici to 7.30.1 ([510ab58](https://github.com/postalsys/certs/commit/510ab586e4c007f459bbb61135a84f6bf21a45ef))

## [1.4.5](https://github.com/postalsys/certs/compare/v1.4.4...v1.4.5) (2026-10-16)


### Bug Fixes

* require https for every ACME URL, bound the error text copied from the CA and read CAA issue parameters ([635c34a](https://github.com/postalsys/certs/commit/635c34a927a0becd2630f89542d8195d6e6f240b))

## [1.4.4](https://github.com/postalsys/certs/compare/v1.4.3...v1.4.4) (2026-09-28)


### Bug Fixes

* **acme:** keep IDN records under one key, recover from stale replaces and accounts, and honour long Retry-After values ([622f02d](https://github.com/postalsys/certs/commit/622f02d983e6225d5cc1cb0e745f0793289fd31a))

## [1.4.3](https://github.com/postalsys/certs/compare/v1.4.2...v1.4.3) (2026-09-27)


### Bug Fixes

* **deps:** update undici to 7.30.0 ([a45497b](https://github.com/postalsys/certs/commit/a45497b1a0e8cc9adaa26b9a1acf14070c84d09d))

## [1.4.2](https://github.com/postalsys/certs/compare/v1.4.1...v1.4.2) (2026-09-11)


### Bug Fixes

* **deps:** update joi to 18.2.9 ([9618362](https://github.com/postalsys/certs/commit/961836268959a15236bb8a98faa1f63050a1a314))

## [1.4.1](https://github.com/postalsys/certs/compare/v1.4.0...v1.4.1) (2026-09-10)


### Bug Fixes

* key a domain under the name it canonicalizes to, however it was spelled ([ea57976](https://github.com/postalsys/certs/commit/ea579767da711a6c7657a2f59a31632ec3da7ba8))

## [1.4.0](https://github.com/postalsys/certs/compare/v1.3.0...v1.4.0) (2026-09-09)


### Features

* say whether this call failed to renew, not only what the record last recorded ([37b1344](https://github.com/postalsys/certs/commit/37b13446891cb5c8dd93b5f050e39b6e3e20b76c))

## [1.3.0](https://github.com/postalsys/certs/compare/v1.2.1...v1.3.0) (2026-09-08)


### Features

* refuse a constructor option the library would not read ([fffab8e](https://github.com/postalsys/certs/commit/fffab8eccc62f1c54481827af043da6685e63baf))

## [1.2.1](https://github.com/postalsys/certs/compare/v1.2.0...v1.2.1) (2026-09-08)


### Bug Fixes

* act on the security and correctness review of the in-house ACME client ([e6f1371](https://github.com/postalsys/certs/commit/e6f1371c34e0b71989284d7c2f0f9784fdc33ddd))

## [1.2.0](https://github.com/postalsys/certs/compare/v1.1.1...v1.2.0) (2026-09-08)


### Features

* replace @root/acme with an in-house RFC 8555 client ([8f2d344](https://github.com/postalsys/certs/commit/8f2d34464cf0c55fb20522d1c06253f0ca0e2d06))

## [1.1.1](https://github.com/postalsys/certs/compare/v1.1.0...v1.1.1) (2026-09-07)


### Bug Fixes

* declare the Node 20 floor this package already has ([1f0a7d4](https://github.com/postalsys/certs/commit/1f0a7d4db4d27cbfc435d7a6ef7f0f39b1a94e47))
* **deps:** update joi to 18.2.8 and undici to 7.29.1 ([2464c07](https://github.com/postalsys/certs/commit/2464c0733919325369e92d65854535796b83f00d))

## [1.1.0](https://github.com/postalsys/certs/compare/v1.0.19...v1.1.0) (2026-09-05)


### Features

* send ACME requests through a caller-supplied undici dispatcher ([11bee5f](https://github.com/postalsys/certs/commit/11bee5f77cdbfabb65722ae96bf1f99a6c017704))

## [1.0.19](https://github.com/postalsys/certs/compare/v1.0.18...v1.0.19) (2026-08-31)


### Bug Fixes

* renew certificates proportionally to their lifetime ([363d3c6](https://github.com/postalsys/certs/commit/363d3c68de452ebe3406858c9006d571ff314565))

## [1.0.18](https://github.com/postalsys/certs/compare/v1.0.17...v1.0.18) (2026-08-24)


### Bug Fixes

* **deps:** update ioredfour to 1.4.3, joi to 18.2.5 and drop the ioredis cap ([43a032d](https://github.com/postalsys/certs/commit/43a032d0bd725bdee937b8fb06aca9546578ab57))

## [1.0.17](https://github.com/postalsys/certs/compare/v1.0.16...v1.0.17) (2026-08-12)


### Bug Fixes

* **deps:** move to joi 18 and replace deprecated msgpack5 ([145d9a5](https://github.com/postalsys/certs/commit/145d9a579a616a2c22a60d981893109f5818e2b8))

## [1.0.16](https://github.com/postalsys/certs/compare/v1.0.15...v1.0.16) (2026-07-20)


### Bug Fixes

* **deps:** update ioredfour to 1.4.2 ([11a565e](https://github.com/postalsys/certs/commit/11a565e5ea7e8ca859dc6719bd5ff3223d2c996c))

## [1.0.15](https://github.com/postalsys/certs/compare/v1.0.14...v1.0.15) (2026-06-13)


### Bug Fixes

* bumped deps ([90788b8](https://github.com/postalsys/certs/commit/90788b881a1d47ecaed2083af3f07436a44cbe09))
* Bumped deps ([471f304](https://github.com/postalsys/certs/commit/471f304bc25327c2738a87b6a85a43b3c24433a5))

## [1.0.14](https://github.com/postalsys/certs/compare/v1.0.13...v1.0.14) (2026-03-23)


### Bug Fixes

* add test suite and CI workflow ([1c5569c](https://github.com/postalsys/certs/commit/1c5569c02386e8ed167672a78980e6f621a8db4a))
* bumped deps ([2673ff0](https://github.com/postalsys/certs/commit/2673ff0db815f0b33b060afba3f9cdfe035cbd44))
* update test matrix to Node 20, 22, 24 ([c20356b](https://github.com/postalsys/certs/commit/c20356b27e8c5e648657c404c57f22375ded0d42))

## [1.0.13](https://github.com/postalsys/certs/compare/v1.0.12...v1.0.13) (2026-03-23)


### Bug Fixes

* bumped deos ([3d8cc4c](https://github.com/postalsys/certs/commit/3d8cc4ce6f5a58c25f9780076dc8adc99f26d279))
* update release workflow to Node 24 and use trusted publishers ([2392f54](https://github.com/postalsys/certs/commit/2392f547f421bbf83f32ffe4e06cbbf3f4cfc80c))

## [1.0.12](https://github.com/postalsys/certs/compare/v1.0.11...v1.0.12) (2025-09-29)


### Bug Fixes

* Bumped deps ([762fc6e](https://github.com/postalsys/certs/commit/762fc6e0c82c63427a46fe99b23db72b8f2c7333))
* do not use uuid library ([5d6716f](https://github.com/postalsys/certs/commit/5d6716f1c856aa9deadd596ac0b85d6433b3fec0))

## [1.0.11](https://github.com/postalsys/certs/compare/v1.0.10...v1.0.11) (2024-09-08)


### Bug Fixes

* **punycode:** Replaced punycode module with punycode.js ([c474acb](https://github.com/postalsys/certs/commit/c474acb46f90885f722a3bbd74ba824bf2a4cdae))

## [1.0.10](https://github.com/postalsys/certs/compare/v1.0.9...v1.0.10) (2024-07-03)


### Bug Fixes

* bumped deps ([dcd7fda](https://github.com/postalsys/certs/commit/dcd7fda5769c9e1e35fc4f06ea403ff0cd8bdef7))

## [1.0.9](https://github.com/postalsys/certs/compare/v1.0.8...v1.0.9) (2024-04-12)


### Bug Fixes

* **deps:** Bumped deps ([ea7066a](https://github.com/postalsys/certs/commit/ea7066a6589672d4bdb55dadf706c89adef518fe))

## [1.0.8](https://github.com/postalsys/certs/compare/v1.0.7...v1.0.8) (2024-02-29)


### Bug Fixes

* **deps:** Bumped deps ([80cd271](https://github.com/postalsys/certs/commit/80cd2710c33c2d3975be8dfde3b8f3f0187f7ad0))

## [1.0.7](https://github.com/postalsys/certs/compare/v1.0.6...v1.0.7) (2023-10-31)


### Bug Fixes

* **deps:** Bumped deps ([38c5e25](https://github.com/postalsys/certs/commit/38c5e2537a1f63e8dd1c3529feecd78794dffde2))

## [1.0.6](https://github.com/postalsys/certs/compare/v1.0.5...v1.0.6) (2023-10-20)


### Bug Fixes

* **deploy:** Set up automatic deployment ([45ea1c7](https://github.com/postalsys/certs/commit/45ea1c71d8a4bf8fdbacefa38fa529022e68748e))
