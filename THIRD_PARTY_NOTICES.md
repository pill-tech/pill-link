# Third-Party Notices

`pill-link` is MIT-licensed ([LICENSE](LICENSE)). The `pill-link` release binaries and the
`ghcr.io/pill-tech/pill-link` images are built from this repository and the Rust crates below,
as resolved by `Cargo.lock`. Where a crate offers a choice of licenses, `pill-link` uses it under
the MIT license (or, where MIT is not offered, the first license listed). Each crate's full license
text ships with its source on [crates.io](https://crates.io).

The TypeScript packages (`web/`, `cf/`) have no runtime dependencies: their `devDependencies`
(TypeScript, Wrangler, type definitions) are build and test tools and are not distributed. The
container image adds Debian's `bookworm-slim` base and `ca-certificates`, under their own licenses
(`/usr/share/doc/*/copyright` in the image).

Regenerate the lists with:

```sh
cargo tree -p pill-link-server -e normal --target all --prefix none --format "{p}|{l}|{r}" --locked | sort -u
```

## Compiled into the binary

| Crate | Version | License |
| --- | --- | --- |
| [`atomic-waker`](https://github.com/smol-rs/atomic-waker) | 1.1.2 | Apache-2.0 OR MIT |
| [`axum`](https://github.com/tokio-rs/axum) | 0.8.9 | MIT |
| [`axum-core`](https://github.com/tokio-rs/axum) | 0.5.6 | MIT |
| [`base64`](https://github.com/marshallpierce/rust-base64) | 0.22.1 | MIT OR Apache-2.0 |
| [`block-buffer`](https://github.com/RustCrypto/utils) | 0.10.4 | MIT OR Apache-2.0 |
| [`bytes`](https://github.com/tokio-rs/bytes) | 1.12.2 | MIT |
| [`cfg-if`](https://github.com/rust-lang/cfg-if) | 1.0.5 | MIT OR Apache-2.0 |
| [`cpufeatures`](https://github.com/RustCrypto/utils) | 0.2.17 | MIT OR Apache-2.0 |
| [`crypto-common`](https://github.com/RustCrypto/traits) | 0.1.7 | MIT OR Apache-2.0 |
| [`curve25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek) | 4.1.3 | BSD-3-Clause |
| [`data-encoding`](https://github.com/ia0/data-encoding) | 2.11.1 | MIT |
| [`digest`](https://github.com/RustCrypto/traits) | 0.10.7 | MIT OR Apache-2.0 |
| [`ed25519`](https://github.com/RustCrypto/signatures) | 2.2.3 | Apache-2.0 OR MIT |
| [`ed25519-dalek`](https://github.com/dalek-cryptography/curve25519-dalek) | 2.2.0 | BSD-3-Clause |
| [`errno`](https://github.com/lambda-fairy/rust-errno) | 0.3.15 | MIT OR Apache-2.0 |
| [`fiat-crypto`](https://github.com/mit-plv/fiat-crypto) | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause |
| [`form_urlencoded`](https://github.com/servo/rust-url) | 1.2.3 | MIT OR Apache-2.0 |
| [`futures-core`](https://github.com/rust-lang/futures-rs) | 0.3.34 | MIT OR Apache-2.0 |
| [`futures-sink`](https://github.com/rust-lang/futures-rs) | 0.3.34 | MIT OR Apache-2.0 |
| [`futures-task`](https://github.com/rust-lang/futures-rs) | 0.3.34 | MIT OR Apache-2.0 |
| [`futures-util`](https://github.com/rust-lang/futures-rs) | 0.3.34 | MIT OR Apache-2.0 |
| [`generic-array`](https://github.com/fizyk20/generic-array) | 0.14.7 | MIT |
| [`getrandom`](https://github.com/rust-random/getrandom) | 0.2.17 | MIT OR Apache-2.0 |
| [`getrandom`](https://github.com/rust-random/getrandom) | 0.3.4 | MIT OR Apache-2.0 |
| [`http`](https://github.com/hyperium/http) | 1.5.0 | MIT OR Apache-2.0 |
| [`http-body`](https://github.com/hyperium/http-body) | 1.1.0 | MIT |
| [`http-body-util`](https://github.com/hyperium/http-body) | 0.1.5 | MIT |
| [`httparse`](https://github.com/seanmonstar/httparse) | 1.10.1 | MIT OR Apache-2.0 |
| [`httpdate`](https://github.com/pyfisch/httpdate) | 1.0.3 | MIT OR Apache-2.0 |
| [`hyper`](https://github.com/hyperium/hyper) | 1.13.0 | MIT |
| [`hyper-util`](https://github.com/hyperium/hyper-util) | 0.1.21 | MIT |
| [`itoa`](https://github.com/dtolnay/itoa) | 1.0.19 | MIT OR Apache-2.0 |
| [`lazy_static`](https://github.com/rust-lang-nursery/lazy-static.rs) | 1.5.1 | MIT OR Apache-2.0 |
| [`libc`](https://github.com/rust-lang/libc) | 0.2.191 | MIT OR Apache-2.0 |
| [`log`](https://github.com/rust-lang/log) | 0.4.35 | MIT OR Apache-2.0 |
| [`matchers`](https://github.com/hawkw/matchers) | 0.2.0 | MIT |
| [`matchit`](https://github.com/ibraheemdev/matchit) | 0.8.4 | MIT AND BSD-3-Clause |
| [`memchr`](https://github.com/BurntSushi/memchr) | 2.8.3 | Unlicense OR MIT |
| [`mime`](https://github.com/hyperium/mime) | 0.3.18 | MIT OR Apache-2.0 |
| [`mio`](https://github.com/tokio-rs/mio) | 1.2.5 | MIT |
| [`nu-ansi-term`](https://github.com/nushell/nu-ansi-term) | 0.50.3 | MIT |
| [`once_cell`](https://github.com/matklad/once_cell) | 1.21.4 | MIT OR Apache-2.0 |
| [`percent-encoding`](https://github.com/servo/rust-url) | 2.3.2 | MIT OR Apache-2.0 |
| [`pin-project-lite`](https://github.com/taiki-e/pin-project-lite) | 0.2.18 | Apache-2.0 OR MIT |
| [`ppv-lite86`](https://github.com/cryptocorrosion/cryptocorrosion) | 0.2.21 | MIT OR Apache-2.0 |
| [`rand`](https://github.com/rust-random/rand) | 0.9.5 | MIT OR Apache-2.0 |
| [`rand_chacha`](https://github.com/rust-random/rand) | 0.9.0 | MIT OR Apache-2.0 |
| [`rand_core`](https://github.com/rust-random/rand) | 0.6.4 | MIT OR Apache-2.0 |
| [`rand_core`](https://github.com/rust-random/rand) | 0.9.5 | MIT OR Apache-2.0 |
| [`regex-automata`](https://github.com/rust-lang/regex) | 0.4.19 | MIT OR Apache-2.0 |
| [`regex-syntax`](https://github.com/rust-lang/regex) | 0.8.12 | MIT OR Apache-2.0 |
| [`ryu`](https://github.com/dtolnay/ryu) | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| [`serde`](https://github.com/serde-rs/serde) | 1.0.229 | MIT OR Apache-2.0 |
| [`serde_core`](https://github.com/serde-rs/serde) | 1.0.229 | MIT OR Apache-2.0 |
| [`serde_json`](https://github.com/serde-rs/json) | 1.0.154 | MIT OR Apache-2.0 |
| [`serde_path_to_error`](https://github.com/dtolnay/path-to-error) | 0.1.20 | MIT OR Apache-2.0 |
| [`serde_urlencoded`](https://github.com/nox/serde_urlencoded) | 0.7.1 | MIT OR Apache-2.0 |
| [`sha1`](https://github.com/RustCrypto/hashes) | 0.10.7 | MIT OR Apache-2.0 |
| [`sha2`](https://github.com/RustCrypto/hashes) | 0.10.9 | MIT OR Apache-2.0 |
| [`sharded-slab`](https://github.com/hawkw/sharded-slab) | 0.1.7 | MIT |
| [`signal-hook-registry`](https://github.com/vorner/signal-hook) | 1.4.8 | MIT OR Apache-2.0 |
| [`signature`](https://github.com/RustCrypto/traits) | 2.2.0 | Apache-2.0 OR MIT |
| [`slab`](https://github.com/tokio-rs/slab) | 0.4.12 | MIT |
| [`smallvec`](https://github.com/smallvec/smallvec) | 1.16.6 | MIT OR Apache-2.0 |
| [`socket2`](https://github.com/rust-lang/socket2) | 0.6.5 | MIT OR Apache-2.0 |
| [`subtle`](https://github.com/dalek-cryptography/subtle) | 2.6.1 | BSD-3-Clause |
| [`sync_wrapper`](https://github.com/Actyx/sync_wrapper) | 1.0.2 | Apache-2.0 |
| [`thiserror`](https://github.com/dtolnay/thiserror) | 2.0.21 | MIT OR Apache-2.0 |
| [`thread_local`](https://github.com/Amanieu/thread_local-rs) | 1.1.10 | MIT OR Apache-2.0 |
| [`tokio`](https://github.com/tokio-rs/tokio) | 1.54.1 | MIT |
| [`tokio-tungstenite`](https://github.com/snapview/tokio-tungstenite) | 0.29.0 | MIT |
| [`tower`](https://github.com/tower-rs/tower) | 0.5.3 | MIT |
| [`tower-layer`](https://github.com/tower-rs/tower) | 0.3.3 | MIT |
| [`tower-service`](https://github.com/tower-rs/tower) | 0.3.3 | MIT |
| [`tracing`](https://github.com/tokio-rs/tracing) | 0.1.44 | MIT |
| [`tracing-core`](https://github.com/tokio-rs/tracing) | 0.1.36 | MIT |
| [`tracing-log`](https://github.com/tokio-rs/tracing) | 0.2.0 | MIT |
| [`tracing-serde`](https://github.com/tokio-rs/tracing) | 0.2.0 | MIT |
| [`tracing-subscriber`](https://github.com/tokio-rs/tracing) | 0.3.23 | MIT |
| [`tungstenite`](https://github.com/snapview/tungstenite-rs) | 0.29.0 | MIT OR Apache-2.0 |
| [`typenum`](https://github.com/paholg/typenum) | 1.20.1 | MIT OR Apache-2.0 |
| [`zerocopy`](https://github.com/google/zerocopy) | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| [`zeroize`](https://github.com/RustCrypto/utils) | 1.9.2 | Apache-2.0 OR MIT |
| [`zmij`](https://github.com/dtolnay/zmij) | 1.0.23 | MIT |

## Used only at build time (procedural macros and their dependencies)

| Crate | Version | License |
| --- | --- | --- |
| [`curve25519-dalek-derive`](https://github.com/dalek-cryptography/curve25519-dalek) | 0.1.1 | MIT OR Apache-2.0 |
| [`proc-macro2`](https://github.com/dtolnay/proc-macro2) | 1.0.107 | MIT OR Apache-2.0 |
| [`quote`](https://github.com/dtolnay/quote) | 1.0.47 | MIT OR Apache-2.0 |
| [`serde_derive`](https://github.com/serde-rs/serde) | 1.0.229 | MIT OR Apache-2.0 |
| [`syn`](https://github.com/dtolnay/syn) | 2.0.119 | MIT OR Apache-2.0 |
| [`syn`](https://github.com/dtolnay/syn) | 3.0.10 | MIT OR Apache-2.0 |
| [`thiserror-impl`](https://github.com/dtolnay/thiserror) | 2.0.21 | MIT OR Apache-2.0 |
| [`tokio-macros`](https://github.com/tokio-rs/tokio) | 2.7.2 | MIT |
| [`tracing-attributes`](https://github.com/tokio-rs/tracing) | 0.1.31 | MIT |
| [`unicode-ident`](https://github.com/dtolnay/unicode-ident) | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| [`zerocopy-derive`](https://github.com/google/zerocopy) | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |

## For platforms the releases do not target (Windows, WebAssembly, UEFI)

Resolved by `Cargo.lock` but not compiled into the macOS and Linux releases.

| Crate | Version | License |
| --- | --- | --- |
| [`r-efi`](https://github.com/r-efi/r-efi) | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| [`wasi`](https://github.com/bytecodealliance/wasi) | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [`wasip2`](https://github.com/bytecodealliance/wasi-rs) | 1.0.1+wasi-0.2.4 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| [`windows-link`](https://github.com/microsoft/windows-rs) | 0.2.1 | MIT OR Apache-2.0 |
| [`windows-sys`](https://github.com/microsoft/windows-rs) | 0.61.2 | MIT OR Apache-2.0 |
| [`wit-bindgen`](https://github.com/bytecodealliance/wit-bindgen) | 0.46.0 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |

## BSD-3-Clause notices

Reproduced from the crates' `LICENSE` files, as their licenses require for binary distribution.

### curve25519-dalek

```text
Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
Copyright (c) 2016-2021 Henry de Valence. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

========================================================================

Portions of curve25519-dalek were originally derived from Adam Langley's
Go ed25519 implementation, found at <https://github.com/agl/ed25519/>,
under the following licence:

========================================================================

Copyright (c) 2012 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER
OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### ed25519-dalek

```text
Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### subtle

```text
Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.
Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### matchit

`matchit` is MIT-licensed, and includes code from `httprouter` under BSD-3-Clause.

```text
MIT License

Copyright (c) 2022 Ibraheem Ahmed

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

```text
BSD 3-Clause License

Copyright (c) 2013, Julien Schmidt
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
