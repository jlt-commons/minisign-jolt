(ns minisign.core
  "Sign and verify with minisign (https://github.com/jedisct1/minisign) keys and
  signatures, file-compatible with the minisign CLI.

  Keys are maps:

    public key  {:algorithm :ed25519 | :slh-dsa
                 :key-id    \"E7620F1842B4E81F\"   ; as minisign prints it
                 :public-key <32 bytes>}
    secret key  {:algorithm ... :key-id ... :secret-key <64 bytes>}

  Signatures, public keys and secret keys travel as the text minisign writes
  to .minisig, .pub and .key files. Failures throw ex-info with a
  :minisign/error key."
  (:require [babashka.fs :as fs]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [minisign.native :as n])
  (:import [java.util Arrays Base64]))

;; --- format constants (minisign.h) ------------------------------------------

(def ^:private comment-prefix "untrusted comment: ")
(def ^:private trusted-comment-prefix "trusted comment: ")
(def ^:private key-id-bytes 8)
(def ^:private comment-max-bytes 1024)
(def ^:private trusted-comment-max-bytes 8192)
(def ^:private slhdsa-ctx (.getBytes "minisign" "UTF-8"))

(def ^:private sig-alg->algorithm {"Ed" :ed25519 "SL" :slh-dsa})
(def ^:private algorithm->sig-alg {:ed25519 "Ed" :slh-dsa "SL"})

;; SeckeyStruct: sig_alg[2] kdf_alg[2] chk_alg[2] kdf_salt[32] opslimit_le[8]
;; memlimit_le[8], then keynum_sk = keynum[8] sk[64] chk[32] (the part scrypt
;; encrypts).
(def ^:private kdf-alg "Sc")
(def ^:private kdf-none (String. (byte-array 2) "ISO-8859-1"))
(def ^:private chk-alg "B2")
(def ^:private salt-bytes 32)
(def ^:private chk-bytes 32)
(def ^:private keynum-sk-offset 54)
(def ^:private keynum-sk-bytes (+ key-id-bytes 64 chk-bytes))
(def ^:private seckey-bytes (+ keynum-sk-offset keynum-sk-bytes))
(def ^:private pubkey-bytes (+ 2 key-id-bytes 32))

;; The largest scrypt limits accepted, read or written: 16x and 8x the
;; 'sensitive' limits minisign writes. minisign itself takes any uint64, so a
;; damaged or crafted .key file could otherwise keep scrypt busy for hours.
(def ^:private kdf-opslimit-max (* 16 n/scrypt-opslimit-sensitive))
(def ^:private kdf-memlimit-max (* 8 n/scrypt-memlimit-sensitive))

;; --- errors -----------------------------------------------------------------

(defn- fail
  ([kind msg] (fail kind msg {}))
  ([kind msg data] (throw (ex-info msg (assoc data :minisign/error kind)))))

;; --- bytes ------------------------------------------------------------------

(defn- utf8 ^bytes [^String s] (.getBytes s "UTF-8"))
(defn- latin1 ^bytes [^String s] (.getBytes s "ISO-8859-1"))
(defn- latin1-str [^bytes b] (String. b "ISO-8859-1"))

(defn- concat-bytes ^bytes [& arrays]
  (let [out (byte-array (reduce + (map alength arrays)))]
    (reduce (fn [off ^bytes a]
              (System/arraycopy a 0 out off (alength a))
              (+ off (alength a)))
            0 arrays)
    out))

(defn- slice ^bytes [^bytes b from len] (Arrays/copyOfRange b (int from) (int (+ from len))))

(defn- xor-bytes ^bytes [^bytes a ^bytes b]
  (let [out (byte-array (alength a))]
    (dotimes [i (alength a)]
      (aset-byte out i (unchecked-byte (bit-xor (aget a i) (aget b i)))))
    out))

(defn- wipe! [^bytes b] (when b (Arrays/fill b (byte 0))))

(defn- b64 [^bytes b] (.encodeToString (Base64/getEncoder) b))

(defn- unb64 [^String s kind what]
  (try (.decode (Base64/getDecoder) (str/trim s))
       (catch Exception _
         (fail kind (str "base64 conversion failed - was an actual " what " given?")))))

(defn- le64 ^bytes [n]
  (let [out (byte-array 8)]
    (dotimes [i 8] (aset-byte out i (unchecked-byte (bit-and 0xff (bit-shift-right n (* 8 i))))))
    out))

(defn- read-le64 [^bytes b off]
  (reduce (fn [acc i] (bit-or (bit-shift-left acc 8) (bit-and 0xff (aget b (+ off i)))))
          0 (range 7 -1 -1)))

;; minisign prints the key number as a little-endian uint64 in %016X.
(defn- keynum->id [^bytes keynum]
  (str/join (map #(format "%02X" (bit-and 0xff %)) (reverse keynum))))

(defn- id->keynum ^bytes [id]
  (when-not (and (string? id) (re-matches #"[0-9A-Fa-f]{16}" id))
    (fail :invalid-key "a key id is 16 hex digits" {:key-id id}))
  (byte-array (map #(unchecked-byte (Integer/parseInt (apply str %) 16))
                   (reverse (partition 2 id)))))

(defn- message-bytes ^bytes [message]
  (cond (bytes? message) message
        (string? message) (utf8 message)
        :else (fail :invalid-message "a message is a byte array or a string"
                    {:type (type message)})))

;; --- comments ---------------------------------------------------------------

(defn- printable?
  "minisign's is_printable: no control characters except tab, no DEL and no C1
  controls."
  [^String s]
  (every? (fn [cp] (or (= cp 9) (and (>= cp 0x20) (not (<= 0x7f cp 0x9f)))))
          (map int (seq s))))

(defn- check-untrusted-comment [c]
  (when (or (re-find #"[\r\n]" c)
            (> (alength (utf8 c)) (- comment-max-bytes (count comment-prefix) 3)))
    (fail :invalid-comment "The untrusted comment must be a single line of up to 1002 bytes"
          {:comment c}))
  c)

(defn- check-trusted-comment [c]
  (when-not (printable? c)
    (fail :invalid-comment "The trusted comment must be a line of printable text" {:comment c}))
  (when (> (alength (utf8 c)) (- trusted-comment-max-bytes (count trusted-comment-prefix) 3))
    (fail :invalid-comment "Trusted comment too long" {:comment c}))
  c)

(defn- default-trusted-comment [file-name prehashed?]
  (str "timestamp:" (quot (System/currentTimeMillis) 1000)
       (when file-name (str "\tfile:" file-name))
       (when prehashed? "\thashed")))

(defn- lines [s] (str/split-lines (str s)))

;; --- public keys ------------------------------------------------------------

(defn- check-algorithm [algorithm]
  (when-not (algorithm->sig-alg algorithm)
    (fail :unsupported-algorithm "algorithm must be :ed25519 or :slh-dsa" {:algorithm algorithm}))
  algorithm)

(defn- check-key
  "K, after checking it is a key map with a known :algorithm, a 16 hex digit
  :key-id and a 32 (public) or 64 (secret) byte array under FIELD."
  [k field]
  (when-not (map? k)
    (fail :invalid-key "a key is a map" {:type (type k)}))
  (check-algorithm (:algorithm k))
  (id->keynum (:key-id k))
  (let [len (if (= field :secret-key) 64 32)
        b (get k field)]
    (when-not (and (bytes? b) (= (alength ^bytes b) len))
      (fail :invalid-key (str "a " (name field) " is " len " bytes")
            {:length (when (bytes? b) (alength ^bytes b))})))
  k)

(defn- pubkey-struct ^bytes [pk]
  (let [{:keys [algorithm key-id public-key]} (check-key pk :public-key)]
    (concat-bytes (latin1 (algorithm->sig-alg algorithm))
                  (id->keynum key-id)
                  public-key)))

(defn public-key->string
  "The public key as the single base64 line minisign accepts with -P."
  [pk]
  (b64 (pubkey-struct pk)))

(defn public-key->file
  "The public key as the contents of a minisign .pub file."
  [pk]
  (let [{:keys [algorithm key-id]} (check-key pk :public-key)]
    (str comment-prefix (if (= algorithm :slh-dsa) "minisign2" "minisign")
         " public key " (str/upper-case key-id) "\n"
         (public-key->string pk) "\n")))

(defn read-public-key
  "Parse a public key from either the base64 line (minisign -P) or the
  contents of a .pub file."
  [s]
  (let [ls (remove str/blank? (lines s))
        line (if (str/starts-with? (or (first ls) "") comment-prefix) (second ls) (first ls))
        b (unb64 (or line "") :invalid-key "public key")]
    (when-not (= (alength b) pubkey-bytes)
      (fail :invalid-key "base64 conversion failed - was an actual public key given?"))
    (let [algorithm (sig-alg->algorithm (latin1-str (slice b 0 2)))]
      (when-not algorithm (fail :unsupported-algorithm "Unsupported signature algorithm"))
      {:algorithm  algorithm
       :key-id     (keynum->id (slice b 2 key-id-bytes))
       :public-key (slice b (+ 2 key-id-bytes) 32)})))

;; --- key generation ---------------------------------------------------------

(defn generate-keypair
  "A new key pair, {:public-key pk :secret-key sk}. Options:

    :algorithm  :ed25519 (default, what every minisign version verifies) or
                :slh-dsa (post-quantum, minisign 2.0+)"
  ([] (generate-keypair {}))
  ([{:keys [algorithm] :or {algorithm :ed25519}}]
   (check-algorithm algorithm)
   (let [[pk sk] (if (= algorithm :slh-dsa) (n/slhdsa-keypair) (n/ed25519-keypair))
         id (keynum->id (n/random-bytes key-id-bytes))]
     {:public-key {:algorithm algorithm :key-id id :public-key pk}
      :secret-key {:algorithm algorithm :key-id id :secret-key sk}})))

(defn public-key
  "The public key of a secret key. Both algorithms store the public key in the
  last 32 bytes of the secret key."
  [sk]
  (let [{:keys [algorithm key-id secret-key]} (check-key sk :secret-key)]
    {:algorithm algorithm :key-id key-id :public-key (slice secret-key 32 32)}))

;; --- secret keys ------------------------------------------------------------

(defn- seckey-chk ^bytes [sig-alg keynum sk]
  (n/blake2b (concat-bytes sig-alg keynum sk) chk-bytes))

(defn- derive-stream
  "The scrypt keystream minisign XORs over keynum_sk, halving the limits while
  libsodium can't allocate the memory, as minisign does. [stream ops mem]."
  [^bytes pwd ^bytes salt opslimit memlimit]
  (when-not (and (integer? opslimit) (<= n/scrypt-opslimit-min opslimit kdf-opslimit-max)
                 (integer? memlimit) (<= n/scrypt-memlimit-min memlimit kdf-memlimit-max))
    (fail :invalid-kdf (str "scrypt limits must be within opslimit " n/scrypt-opslimit-min
                            ".." kdf-opslimit-max " and memlimit " n/scrypt-memlimit-min
                            ".." kdf-memlimit-max)
          {:opslimit opslimit :memlimit memlimit}))
  (loop [ops opslimit mem memlimit]
    (when (or (< ops n/scrypt-opslimit-min) (< mem n/scrypt-memlimit-min))
      (fail :kdf "Unable to complete key derivation - More memory would be needed"))
    (if-let [stream (n/scrypt pwd salt ops mem keynum-sk-bytes)]
      [stream ops mem]
      (recur (quot ops 2) (quot mem 2)))))

(defn secret-key->file
  "The secret key as the contents of a minisign .key file. Options:

    :password   encrypt the key with it (scrypt, as minisign does). Without
                one the key is stored unencrypted (minisign -W).
    :comment    the untrusted comment line
    :kdf        {:opslimit n :memlimit n}, default minisign's 'sensitive'
                limits (about 1 GiB and a few seconds). Lower limits are still
                readable by minisign but weaker against guessing. Limits
                outside opslimit 32768..2^29 and memlimit 16 MiB..8 GiB
                throw :invalid-kdf.

  Store the result where only its owner can read it (see spit-secret-key)."
  ([sk] (secret-key->file sk {}))
  ([sk {:keys [password comment kdf]}]
   (let [{:keys [algorithm key-id secret-key]} (check-key sk :secret-key)
         sig-alg (latin1 (algorithm->sig-alg algorithm))
         keynum  (id->keynum key-id)
         chk     (seckey-chk sig-alg keynum secret-key)
         plain   (concat-bytes keynum secret-key chk)
         comment (check-untrusted-comment
                  (or comment (if (= algorithm :slh-dsa)
                                "minisign2 encrypted secret key"
                                "minisign encrypted secret key")))
         [kdf-bytes salt ops mem keynum-sk]
         (if password
           (let [salt (n/random-bytes salt-bytes)
                 pwd  (utf8 password)
                 [stream ops mem] (derive-stream pwd salt
                                                 (:opslimit kdf n/scrypt-opslimit-sensitive)
                                                 (:memlimit kdf n/scrypt-memlimit-sensitive))]
             (try [(latin1 kdf-alg) salt ops mem (xor-bytes plain stream)]
                  (finally (wipe! stream) (wipe! pwd) (wipe! plain))))
           [(latin1 kdf-none) (byte-array salt-bytes) 0 0 plain])
         struct (concat-bytes sig-alg kdf-bytes (latin1 chk-alg) salt (le64 ops) (le64 mem) keynum-sk)]
     (try (str comment-prefix comment "\n" (b64 struct) "\n")
          (finally (wipe! struct) (wipe! keynum-sk))))))

(defn read-secret-key
  "Parse the contents of a minisign .key file. Options:

    :password  required when the key is encrypted

  Throws :wrong-password when the password does not decrypt the key."
  ([s] (read-secret-key s {}))
  ([s {:keys [password]}]
   (let [[_ line] (lines s)
         b (unb64 (or line "") :invalid-key "secret key")]
     (when-not (= (alength b) seckey-bytes)
       (fail :invalid-key "base64 conversion failed - was an actual secret key given?"))
     (let [sig-alg (slice b 0 2)
           algorithm (sig-alg->algorithm (latin1-str sig-alg))
           kdf (latin1-str (slice b 2 2))
           encrypted? (= kdf kdf-alg)]
       (when-not algorithm (fail :unsupported-algorithm "Unsupported signature algorithm"))
       (when-not (= (latin1-str (slice b 4 2)) chk-alg)
         (fail :invalid-key "Unsupported checksum function"))
       (when-not (or encrypted? (= kdf kdf-none))
         (fail :invalid-key "Unsupported key derivation function"))
       (let [keynum-sk
             (if encrypted?
               ;; read-le64 wraps values of 2^63 and up to negative numbers
               (let [opslimit (read-le64 b 38)
                     memlimit (read-le64 b 46)]
                 (when-not password
                   (fail :password-required "The secret key is encrypted; a :password is needed"))
                 (when-not (and (<= 1024 memlimit kdf-memlimit-max)
                                (<= 0 opslimit kdf-opslimit-max))
                   (fail :invalid-key "The secret key can't be decrypted - The file may be damaged"
                         {:opslimit opslimit :memlimit memlimit}))
                 (let [pwd (utf8 password)
                       stream (or (n/scrypt pwd (slice b 6 salt-bytes) opslimit memlimit
                                            keynum-sk-bytes)
                                  (fail :kdf "Unable to complete key derivation - This probably means out of memory"))]
                   (try (xor-bytes (slice b keynum-sk-offset keynum-sk-bytes) stream)
                        (finally (wipe! stream) (wipe! pwd)))))
               (slice b keynum-sk-offset keynum-sk-bytes))
             keynum (slice keynum-sk 0 key-id-bytes)
             sk     (slice keynum-sk key-id-bytes 64)
             chk    (slice keynum-sk (+ key-id-bytes 64) chk-bytes)]
         (wipe! keynum-sk)
         (wipe! b)
         ;; minisign checks the checksum of every encrypted key, and of
         ;; unencrypted SLH-DSA keys; old unencrypted Ed25519 keys have none.
         (when (and (or encrypted? (= algorithm :slh-dsa))
                    (not (Arrays/equals chk (seckey-chk sig-alg keynum sk))))
           (wipe! sk)
           (wipe! chk)
           (if encrypted?
             (fail :wrong-password "Wrong password for that key")
             (fail :invalid-key "The secret key is damaged")))
         (wipe! chk)
         {:algorithm algorithm :key-id (keynum->id keynum) :secret-key sk})))))

(defn spit-secret-key
  "Write the .key file contents S (from secret-key->file) to a new file at
  PATH, created readable and writable by its owner only (on POSIX systems).
  Options:

    :overwrite?  replace an existing file (minisign -f); without it an
                 existing file throws :key-file-exists"
  ([path s] (spit-secret-key path s {}))
  ([path s {:keys [overwrite?]}]
   (let [f (io/file path)
         exists #(fail :key-file-exists (str path " already exists") {:path (str path)})]
     (when-let [parent (.getParentFile f)] (.mkdirs parent))
     (when (fs/exists? f)
       (if overwrite? (fs/delete f) (exists)))
     ;; create the file with its final permissions, so it is never readable
     ;; by others, even while empty
     (try (if (fs/windows?)
            (fs/create-file f)
            (fs/create-file f {:posix-file-permissions "rw-------"}))
          (catch java.nio.file.FileAlreadyExistsException _ (exists)))
     (spit f s)
     path)))

;; --- signing ----------------------------------------------------------------

(defn- format-of [algorithm legacy?]
  (cond (= algorithm :slh-dsa) :slh-dsa
        legacy? :legacy
        :else :prehashed))

(defn- signed-message
  "What the detached signature actually covers, given the message as either
  bytes (in memory) or an InputStream factory: the message itself for legacy
  signatures, its BLAKE2b-512 for prehashed ones, and SHA-256 || trusted
  comment for SLH-DSA."
  ^bytes [fmt message open trusted-comment]
  (case fmt
    :legacy    (or message (with-open [in ^java.io.InputStream (open)] (.readAllBytes in)))
    :prehashed (if message
                 (n/blake2b message 64)
                 (with-open [in ^java.io.InputStream (open)] (n/blake2b-512-stream in)))
    :slh-dsa   (concat-bytes (if message
                               (n/sha256-stream (java.io.ByteArrayInputStream. message))
                               (with-open [in ^java.io.InputStream (open)] (n/sha256-stream in)))
                             (utf8 trusted-comment))))

(defn- sign*
  [sk message open {:keys [comment trusted-comment legacy? file-name]}]
  (let [{:keys [algorithm key-id secret-key]} (check-key sk :secret-key)
        fmt (format-of algorithm legacy?)
        trusted-comment (check-trusted-comment
                         (if (str/blank? trusted-comment)
                           (default-trusted-comment file-name (not= fmt :legacy))
                           trusted-comment))
        comment (check-untrusted-comment
                 (or comment (if (= algorithm :slh-dsa)
                               "signature from minisign2 secret key"
                               "signature from minisign secret key")))
        m (signed-message fmt message open trusted-comment)
        sig (if (= fmt :slh-dsa)
              (n/slhdsa-sign secret-key m slhdsa-ctx)
              (n/ed25519-sign secret-key m))
        sig-struct (concat-bytes (latin1 (case fmt :slh-dsa "SL" :prehashed "ED" :legacy "Ed"))
                                 (id->keynum key-id) sig)]
    (str comment-prefix comment "\n"
         (b64 sig-struct) "\n"
         trusted-comment-prefix trusted-comment "\n"
         (when-not (= fmt :slh-dsa)
           (str (b64 (n/ed25519-sign secret-key (concat-bytes sig (utf8 trusted-comment)))) "\n")))))

(defn sign
  "Sign MESSAGE (a byte array or a string, signed as UTF-8) with the secret key
  SK. Returns the .minisig file contents. Options:

    :trusted-comment  signed along with the message; default
                      \"timestamp:<unix time>\" (+ \"\\tfile:<name>\" and
                      \"\\thashed\" as minisign writes them)
    :comment          the untrusted comment line
    :file-name        the name put in the default trusted comment
    :legacy?          Ed25519 only: sign the message itself rather than its
                      BLAKE2b hash (minisign -l), for verifiers older than 0.8"
  ([sk message] (sign sk message {}))
  ([sk message opts]
   (sign* sk (message-bytes message) nil opts)))

(defn sign-file
  "Sign the file at PATH, streaming it (except for :legacy? signatures, which
  need the whole file in memory). Returns the .minisig file contents. Takes
  sign's options; :file-name defaults to the file's name."
  ([sk path] (sign-file sk path {}))
  ([sk path opts]
   (let [f (io/file path)]
     (sign* sk nil #(java.io.FileInputStream. f)
            (merge {:file-name (.getName f)} opts)))))

;; --- verification -----------------------------------------------------------

(defn read-signature
  "Parse the contents of a .minisig file into
  {:algorithm :format :key-id :signature :trusted-comment :global-signature
   :untrusted-comment}, without verifying anything."
  [s]
  (let [[c1 sig-line tc-line global-line] (lines s)]
    (when-not (and c1 (str/starts-with? c1 comment-prefix))
      (fail :invalid-signature (str "Untrusted signature comment should start with \"" comment-prefix "\"")))
    (let [b (unb64 (or sig-line "") :invalid-signature "signature")
          _ (when (< (alength b) (+ 2 key-id-bytes n/ed25519-signature-bytes))
              (fail :invalid-signature "base64 conversion failed - was an actual signature given?"))
          sig-alg (latin1-str (slice b 0 2))
          fmt (case sig-alg
                "ED" :prehashed
                "Ed" :legacy
                "SL" :slh-dsa
                (fail :unsupported-algorithm "Unsupported signature algorithm"))
          sig-len (if (= fmt :slh-dsa) n/slhdsa-signature-bytes n/ed25519-signature-bytes)]
      (when-not (= (alength b) (+ 2 key-id-bytes sig-len))
        (fail :invalid-signature "The signature is truncated or damaged"))
      (when-not (and tc-line (str/starts-with? tc-line trusted-comment-prefix))
        (fail :invalid-signature (str "Trusted signature comment should start with \"" trusted-comment-prefix "\"")))
      (let [tc (subs tc-line (count trusted-comment-prefix))]
        (when-not (printable? tc)
          (fail :invalid-signature "Signature file contains unprintable characters"))
        (cond-> {:algorithm (if (= fmt :slh-dsa) :slh-dsa :ed25519)
                 :format fmt
                 :key-id (keynum->id (slice b 2 key-id-bytes))
                 :signature (slice b (+ 2 key-id-bytes) sig-len)
                 :trusted-comment tc
                 :untrusted-comment (subs c1 (count comment-prefix))}
          (not= fmt :slh-dsa)
          (assoc :global-signature
                 (let [g (unb64 (or global-line "") :invalid-signature "signature")]
                   (when-not (= (alength g) n/ed25519-signature-bytes)
                     (fail :invalid-signature "base64 conversion failed - was an actual signature given?"))
                   g)))))))

(defn- verify*
  [pk message open signature {:keys [allow-legacy?] :or {allow-legacy? true}}]
  (let [{:keys [format key-id trusted-comment] :as sig} (read-signature signature)
        pk (check-key (if (string? pk) (read-public-key pk) pk) :public-key)]
    (when (and (= format :legacy) (not allow-legacy?))
      (fail :legacy-signature "Legacy (non-prehashed) signature found"))
    (when-not (= (:algorithm sig) (:algorithm pk))
      (fail :algorithm-mismatch
            (str "This is an " (if (= format :slh-dsa) "SLH-DSA" "Ed25519")
                 " signature, but the public key is an "
                 (if (= format :slh-dsa) "Ed25519" "SLH-DSA") " key")))
    (when-not (= key-id (str/upper-case (:key-id pk)))
      (fail :key-id-mismatch
            (str "Signature key id is " key-id " but the key id in the public key is " (:key-id pk))
            {:signature-key-id key-id :public-key-id (:key-id pk)}))
    (let [m (signed-message format message open trusted-comment)
          ok? (if (= format :slh-dsa)
                (n/slhdsa-verify? (:public-key pk) m (:signature sig) slhdsa-ctx)
                (n/ed25519-verify? (:public-key pk) m (:signature sig)))]
      (when-not ok? (fail :verification-failed "Signature verification failed"))
      (when (and (not= format :slh-dsa)
                 (not (n/ed25519-verify? (:public-key pk)
                                         (concat-bytes (:signature sig) (utf8 trusted-comment))
                                         (:global-signature sig))))
        (fail :comment-verification-failed "Comment signature verification failed"))
      (select-keys sig [:algorithm :format :key-id :trusted-comment :untrusted-comment]))))

(defn verify
  "Verify SIGNATURE (.minisig file contents) of MESSAGE (a byte array or a
  string, as UTF-8) against the public key PK (a key map, or a string
  read-public-key accepts). Returns {:algorithm :format :key-id
  :trusted-comment :untrusted-comment}; throws ex-info when the signature does
  not verify. Options:

    :allow-legacy?  accept non-prehashed Ed25519 signatures (default true;
                    false is minisign -H)"
  ([pk message signature] (verify pk message signature {}))
  ([pk message signature opts]
   (verify* pk (message-bytes message) nil signature opts)))

(defn verify-file
  "Verify SIGNATURE of the file at PATH, streaming it. Takes verify's options."
  ([pk path signature] (verify-file pk path signature {}))
  ([pk path signature opts]
   (let [f (io/file path)]
     (verify* pk nil #(java.io.FileInputStream. f) signature opts))))

(defn valid?
  "Whether SIGNATURE of MESSAGE verifies against PK (see verify)."
  ([pk message signature] (valid? pk message signature {}))
  ([pk message signature opts]
   (try (verify pk message signature opts) true
        (catch clojure.lang.ExceptionInfo e
          (if (:minisign/error (ex-data e)) false (throw e))))))
