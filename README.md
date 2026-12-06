# minisign-jolt

[minisign](https://github.com/jedisct1/minisign) signatures for [jolt](https://jolt-lang.net):
generate keys, sign, and verify, file-compatible with the minisign CLI in both directions.
Supports Ed25519 keys (every minisign version) and the post-quantum SLH-DSA keys of minisign 2.0.

```clojure
(require '[minisign.core :as minisign])

;; verify a minisign release with its published key
(minisign/verify-file "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
                      "minisign-2.0.0.tar.gz"
                      (slurp "minisign-2.0.0.tar.gz.minisig"))
;=> {:algorithm :ed25519, :format :prehashed, :key-id "E7620F1842B4E81F",
;    :trusted-comment "timestamp:1796500230\tfile:minisign-2.0.0.tar.gz\thashed",
;    :untrusted-comment "signature from minisign secret key"}
```

## Install

```clojure
;; deps.edn
{:deps {io.github.jlt-commons/minisign-jolt {:git/url "https://github.com/jlt-commons/minisign-jolt"
                                             :git/sha "<sha>"}}}
```

Requirements:

- **libsodium**, which supplies Ed25519, BLAKE2b, scrypt and randomness (the minisign CLI uses
  the same library). Install it with `apt install libsodium23`, `brew install libsodium`, or your
  platform's package. 1.0.18 and newer both work.
- **A C compiler** (`cc`), needed once. SLH-DSA comes from minisign's own header-only
  `slh-dsa.h`, vendored in `native/`. jolt compiles it into `native/libslhdsa.{so,dylib}` with the
  `native` task the first time the library is missing, which for a git dependency happens in
  jolt's gitlibs checkout.
- jolt 0.8.26 or newer.

## Usage

```clojure
;; keys
(def kp (minisign/generate-keypair))                       ; Ed25519
(def pq (minisign/generate-keypair {:algorithm :slh-dsa})) ; SLH-DSA-SHA2-128s

(minisign/public-key->string (:public-key kp))  ;=> "RWQ..."  (what minisign -P takes)
(spit "my.pub" (minisign/public-key->file (:public-key kp)))
(minisign/spit-secret-key "my.key"               ; created with 0600 permissions
                          (minisign/secret-key->file (:secret-key kp) {:password "correct horse"}))

(def sk (minisign/read-secret-key (slurp "my.key") {:password "correct horse"}))
(def pk (minisign/read-public-key (slurp "my.pub")))  ; or the bare base64 line
(minisign/public-key sk)                              ; a secret key's public key

;; sign: bytes or a string (as UTF-8), or a file (streamed)
(def sig (minisign/sign sk "hello" {:trusted-comment "release 1.0"}))
(spit "app.tar.gz.minisig" (minisign/sign-file sk "app.tar.gz"))

;; verify: returns a map, or throws ex-info
(minisign/verify pk "hello" sig)          ;=> {... :trusted-comment "release 1.0"}
(minisign/verify-file pk "app.tar.gz" (slurp "app.tar.gz.minisig"))
(minisign/valid? pk "hello" sig)          ;=> true
```

Files written by this library work with `minisign -V`, `-S` and `-R`. Keys and signatures
written by `minisign` work here, including encrypted secret keys.

### Keys

| | |
|---|---|
| public key | `{:algorithm :ed25519 \| :slh-dsa, :key-id "E7620F1842B4E81F", :public-key <32 bytes>}` |
| secret key | `{:algorithm ..., :key-id ..., :secret-key <64 bytes>}` |

`:key-id` is the hex form minisign prints. Secret key bytes sit in an ordinary byte array on the
jolt heap and are not wiped when you drop them. The C buffers this library uses are wiped
after every call.

### Options

`sign` / `sign-file`:

- `:trusted-comment`: signed along with the message. The default, as minisign writes it, is
  `timestamp:<unix time>` followed by `\tfile:<name>` and `\thashed`.
- `:comment`: the untrusted comment line.
- `:file-name`: the name used in the default trusted comment (`sign-file` fills it in).
- `:legacy?`: Ed25519 only. Signs the whole message instead of its BLAKE2b hash, the same as
  `minisign -l`, for verifiers older than minisign 0.8. A legacy signature needs the whole message
  in memory.

`verify` / `verify-file`:

- `:allow-legacy?`: accept non-prehashed signatures. Defaults to `true`; `false` is the same as
  `minisign -H`.

`secret-key->file`:

- `:password`: encrypts the key with scrypt, as minisign does. Without it the key is written
  unencrypted, like `minisign -W`.
- `:comment`: the untrusted comment line.
- `:kdf {:opslimit n :memlimit n}`: the default is minisign's "sensitive" limits, about 1 GiB of
  memory and a couple of seconds. Lower limits still produce a key minisign can read, but one that
  is weaker against password guessing. Limits must be within opslimit 32768..2^29 and memlimit
  16 MiB..8 GiB; `read-secret-key` refuses key files that ask for more, so a damaged or crafted
  file can't keep scrypt running for hours.

`spit-secret-key` creates the file with owner-only permissions and refuses to replace an existing
file unless given `{:overwrite? true}` (like `minisign -f`).

### Errors

All errors are `ex-info` with a `:minisign/error` key:

| `:minisign/error` | meaning |
|---|---|
| `:verification-failed` | the signature doesn't match the message |
| `:comment-verification-failed` | the trusted comment was altered (Ed25519) |
| `:key-id-mismatch` | the signature was made by a different key |
| `:algorithm-mismatch` | an Ed25519 signature checked with an SLH-DSA key, or the reverse |
| `:legacy-signature` | a legacy signature with `:allow-legacy? false` |
| `:invalid-signature` / `:invalid-key` | malformed input |
| `:unsupported-algorithm` | an unknown algorithm tag |
| `:password-required` / `:wrong-password` | encrypted secret keys |
| `:invalid-comment` | a comment with a line break, unprintable characters, or over the length limit |
| `:kdf` | scrypt couldn't get enough memory |
| `:invalid-kdf` | `:kdf` limits outside the accepted range |
| `:key-file-exists` | `spit-secret-key` would replace an existing file |

## How it maps to minisign

minisign is a command-line program that exits on errors, so it can't be loaded as a library.
This library binds the C primitives minisign itself uses and implements minisign's file formats
in Clojure, following `minisign.c`:

- `minisign.native`: jolt.ffi bindings to libsodium and to minisign's `slh-dsa.h`. Both libraries
  are declared in `deps.edn` under `:jolt/native`.
- `minisign.core`: key, signature and secret-key file encoding, prehashing (BLAKE2b-512 for
  Ed25519, SHA-256 plus the trusted comment with the `"minisign"` context for SLH-DSA),
  checksums, and scrypt key encryption.

The tests verify the official minisign 2.0.0 release signatures, and keys and signatures made by
the minisign 2.0.0 CLI (`test/fixtures/`).

```sh
jolt test
```

## License

ISC, like minisign. `native/slh-dsa.h` is Frank Denis's, under the ISC license in its header.
