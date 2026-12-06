(ns minisign.native
  "The C functions minisign-jolt calls: libsodium's Ed25519, BLAKE2b, SHA-256,
  scrypt and CSPRNG, and the SLH-DSA-SHA2-128s functions of minisign's own
  slh-dsa.h (compiled into native/libslhdsa by the `native` task). Both
  libraries are declared in deps.edn's :jolt/native, so they are loaded before
  this namespace and the bindings resolve at load.

  Everything here takes and returns byte arrays; C buffers live only for the
  duration of one call and are wiped before they are freed."
  (:require [jolt.ffi :as ffi]))

;; --- libsodium --------------------------------------------------------------

(ffi/defcfn ^:private c-sodium-init "sodium_init" [] :int)
(ffi/defcfn ^:private c-memzero "sodium_memzero" [:pointer :size_t] :void)
(ffi/defcfn ^:private c-randombytes "randombytes_buf" [:pointer :size_t] :void)

(ffi/defcfn ^:private c-sign-keypair "crypto_sign_keypair" [:pointer :pointer] :int)
(ffi/defcfn ^:private c-sign-detached "crypto_sign_detached"
  [:pointer :pointer :pointer :uint64 :pointer] :int)
(ffi/defcfn ^:private c-sign-verify-detached "crypto_sign_verify_detached"
  [:pointer :pointer :uint64 :pointer] :int)

(ffi/defcfn ^:private c-generichash "crypto_generichash"
  [:pointer :size_t :pointer :uint64 :pointer :size_t] :int)
(ffi/defcfn ^:private c-generichash-statebytes "crypto_generichash_statebytes" [] :size_t)
(ffi/defcfn ^:private c-generichash-init "crypto_generichash_init"
  [:pointer :pointer :size_t :size_t] :int)
(ffi/defcfn ^:private c-generichash-update "crypto_generichash_update"
  [:pointer :pointer :uint64] :int)
(ffi/defcfn ^:private c-generichash-final "crypto_generichash_final"
  [:pointer :pointer :size_t] :int)

(ffi/defcfn ^:private c-sha256-statebytes "crypto_hash_sha256_statebytes" [] :size_t)
(ffi/defcfn ^:private c-sha256-init "crypto_hash_sha256_init" [:pointer] :int)
(ffi/defcfn ^:private c-sha256-update "crypto_hash_sha256_update" [:pointer :pointer :uint64] :int)
(ffi/defcfn ^:private c-sha256-final "crypto_hash_sha256_final" [:pointer :pointer] :int)

;; scrypt at minisign's "sensitive" limits takes seconds and a GiB of memory.
(ffi/defcfn ^:private c-scrypt "crypto_pwhash_scryptsalsa208sha256"
  [:pointer :uint64 :pointer :uint64 :pointer :uint64 :size_t] :int :blocking)

;; --- slh-dsa.h --------------------------------------------------------------

(ffi/defcfn ^:private c-slhdsa-seed-keypair "slhdsa_seed_keypair" [:pointer :pointer :pointer] :int)
(ffi/defcfn ^:private c-slhdsa-sign "slhdsa_sign_detached_ctx"
  [:pointer :pointer :size_t :pointer :size_t :pointer :pointer] :int :blocking)
(ffi/defcfn ^:private c-slhdsa-verify "slhdsa_verify_detached_ctx"
  [:pointer :size_t :pointer :size_t :pointer :size_t :pointer] :int :blocking)

;; sodium_init is idempotent and thread-safe; it returns 1 when already done.
(when (neg? (c-sodium-init))
  (throw (ex-info "libsodium failed to initialize" {:minisign/error :sodium-init})))

;; --- sizes ------------------------------------------------------------------

(def ed25519-public-key-bytes 32)
(def ed25519-secret-key-bytes 64)
(def ed25519-signature-bytes 64)
(def slhdsa-public-key-bytes 32)
(def slhdsa-secret-key-bytes 64)
(def slhdsa-seed-bytes 48)
(def slhdsa-rnd-bytes 16)
(def slhdsa-signature-bytes 7856)

;; --- C buffers --------------------------------------------------------------

(defn- copy-in
  "A fresh C buffer holding the bytes of BA (at least 1 byte, so an empty array
  still gets a valid pointer)."
  [^bytes ba]
  (let [p (ffi/alloc (max 1 (alength ba)))]
    (when (pos? (alength ba)) (ffi/write-array p ba))
    p))

(defn- release! [p n]
  (c-memzero p (max 1 n))
  (ffi/free p))

(defn- with-buffers
  "Copy each byte array of INPUTS into C memory and allocate an output buffer
  of each size in OUTPUTS, call (f in-ptrs out-ptrs), then wipe and free them
  all. Returns [ret out-arrays]."
  [inputs outputs f]
  (let [ins  (mapv copy-in inputs)
        outs (mapv #(ffi/alloc (max 1 %)) outputs)]
    (try
      (let [ret (f ins outs)]
        [ret (mapv (fn [p n] (if (pos? n) (ffi/read-array p n) (byte-array 0))) outs outputs)])
      (finally
        (doseq [[p ba] (map vector ins inputs)] (release! p (alength ^bytes ba)))
        (doseq [[p n] (map vector outs outputs)] (release! p n))))))

(defn- check-length!
  "Throw unless BA is a byte array of exactly N bytes: the C functions read a
  fixed number of bytes from key arguments, so a shorter array would be read
  past its end."
  [ba n what]
  (when-not (and (bytes? ba) (= (alength ^bytes ba) n))
    (throw (ex-info (str what " must be " n " bytes")
                    {:minisign/error :invalid-key
                     :length (when (bytes? ba) (alength ^bytes ba))}))))

(defn- check! [ret what]
  (when-not (zero? ret)
    (throw (ex-info (str what " failed") {:minisign/error :native :function what :ret ret}))))

;; --- randomness -------------------------------------------------------------

(defn random-bytes
  "N bytes from libsodium's CSPRNG."
  [n]
  (let [[_ [out]] (with-buffers [] [n] (fn [_ [o]] (c-randombytes o n)))]
    out))

;; --- Ed25519 ----------------------------------------------------------------

(defn ed25519-keypair
  "A fresh Ed25519 key pair, [public-key secret-key] (32 and 64 bytes)."
  []
  (let [[ret [pk sk]] (with-buffers [] [ed25519-public-key-bytes ed25519-secret-key-bytes]
                        (fn [_ [pk sk]] (c-sign-keypair pk sk)))]
    (check! ret "crypto_sign_keypair")
    [pk sk]))

(defn ed25519-sign
  "The 64-byte detached Ed25519 signature of MESSAGE under the 64-byte secret key SK."
  [^bytes sk ^bytes message]
  (check-length! sk ed25519-secret-key-bytes "An Ed25519 secret key")
  (let [[ret [sig]] (with-buffers [message sk] [ed25519-signature-bytes]
                      (fn [[m k] [s]] (c-sign-detached s ffi/null m (alength message) k)))]
    (check! ret "crypto_sign_detached")
    sig))

(defn ed25519-verify?
  "Whether SIG is a valid Ed25519 signature of MESSAGE under the public key PK."
  [^bytes pk ^bytes message ^bytes sig]
  (and (= (alength sig) ed25519-signature-bytes)
       (= (alength pk) ed25519-public-key-bytes)
       (let [[ret] (with-buffers [sig message pk] []
                     (fn [[s m k] _] (c-sign-verify-detached s m (alength message) k)))]
         (zero? ret))))

;; --- BLAKE2b ----------------------------------------------------------------

(defn blake2b
  "The OUT-LEN byte BLAKE2b hash of DATA (unkeyed)."
  [^bytes data out-len]
  (let [[ret [h]] (with-buffers [data] [out-len]
                    (fn [[d] [o]] (c-generichash o out-len d (alength data) ffi/null 0)))]
    (check! ret "crypto_generichash")
    h))

;; --- incremental hashing ----------------------------------------------------

(def ^:private chunk-size 65536)

(defn- hash-stream
  "Feed the bytes of the java.io.InputStream IN through an incremental hash.
  INIT!, UPDATE! and FINAL! take the C state pointer (and a chunk pointer and
  length, or an output pointer)."
  [^java.io.InputStream in state-bytes out-len init! update! final!]
  (let [state (ffi/alloc state-bytes)
        chunk (ffi/alloc chunk-size)
        out   (ffi/alloc out-len)
        buf   (byte-array chunk-size)]
    (try
      (init! state)
      (loop []
        (let [n (.read in buf)]
          (when (pos? n)
            (ffi/write-array chunk (if (= n chunk-size) buf (java.util.Arrays/copyOf buf n)))
            (update! state chunk n))
          (when-not (neg? n) (recur))))
      (final! state out)
      (ffi/read-array out out-len)
      (finally
        (release! state state-bytes)
        (release! chunk chunk-size)
        (release! out out-len)))))

(defn blake2b-512-stream
  "The 64-byte BLAKE2b hash of everything readable from the InputStream IN.
  minisign's prehashed (\"ED\") signatures sign this."
  [in]
  (hash-stream in (c-generichash-statebytes) 64
               #(check! (c-generichash-init % ffi/null 0 64) "crypto_generichash_init")
               #(check! (c-generichash-update %1 %2 %3) "crypto_generichash_update")
               #(check! (c-generichash-final %1 %2 64) "crypto_generichash_final")))

(defn sha256-stream
  "The 32-byte SHA-256 hash of everything readable from the InputStream IN.
  minisign's SLH-DSA signatures cover this digest followed by the trusted comment."
  [in]
  (hash-stream in (c-sha256-statebytes) 32
               #(check! (c-sha256-init %) "crypto_hash_sha256_init")
               #(check! (c-sha256-update %1 %2 %3) "crypto_hash_sha256_update")
               #(check! (c-sha256-final %1 %2) "crypto_hash_sha256_final")))

;; --- scrypt -----------------------------------------------------------------

(def scrypt-opslimit-sensitive 33554432)
(def scrypt-memlimit-sensitive 1073741824)
(def scrypt-opslimit-min 32768)
(def scrypt-memlimit-min 16777216)

(defn scrypt
  "OUT-LEN bytes derived from PASSWORD (bytes) and the 32-byte SALT with
  scrypt(salsa20/8, sha256) at the given limits, or nil when the derivation
  fails (libsodium could not allocate MEMLIMIT bytes)."
  [^bytes password ^bytes salt opslimit memlimit out-len]
  (let [[ret [out]] (with-buffers [password salt] [out-len]
                      (fn [[p s] [o]]
                        (c-scrypt o out-len p (alength password) s opslimit memlimit)))]
    (when (zero? ret) out)))

;; --- SLH-DSA ----------------------------------------------------------------

(defn slhdsa-keypair
  "A fresh SLH-DSA-SHA2-128s key pair from a random seed, [public-key secret-key]
  (32 and 64 bytes)."
  []
  (let [seed (random-bytes slhdsa-seed-bytes)
        [ret [pk sk]] (with-buffers [seed] [slhdsa-public-key-bytes slhdsa-secret-key-bytes]
                        (fn [[s] [pk sk]] (c-slhdsa-seed-keypair pk sk s)))]
    (java.util.Arrays/fill ^bytes seed (byte 0))
    (check! ret "slhdsa_seed_keypair")
    [pk sk]))

(defn slhdsa-sign
  "The SLH-DSA signature of MESSAGE under SK, with the context string CTX (bytes)."
  [^bytes sk ^bytes message ^bytes ctx]
  (check-length! sk slhdsa-secret-key-bytes "An SLH-DSA secret key")
  (let [rnd (random-bytes slhdsa-rnd-bytes)
        [ret [sig]] (with-buffers [message ctx sk rnd] [slhdsa-signature-bytes]
                      (fn [[m c k r] [s]]
                        (c-slhdsa-sign s m (alength message) c (alength ctx) k r)))]
    (check! ret "slhdsa_sign_detached_ctx")
    sig))

(defn slhdsa-verify?
  "Whether SIG is a valid SLH-DSA signature of MESSAGE with context CTX under PK."
  [^bytes pk ^bytes message ^bytes sig ^bytes ctx]
  (and (= (alength pk) slhdsa-public-key-bytes)
       (let [[ret] (with-buffers [sig message ctx pk] []
                     (fn [[s m c k] _]
                       (c-slhdsa-verify s (alength sig) m (alength message) c (alength ctx) k)))]
         (zero? ret))))
