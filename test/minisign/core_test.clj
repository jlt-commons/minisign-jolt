(ns minisign.core-test
  (:require [babashka.fs]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [minisign.core :as m]))

;; Fixtures: the minisign 2.0.0 source tarball and its official .minisig
;; (Ed25519) and .minisig2 (SLH-DSA) from github.com/jedisct1/minisign/releases,
;; and keys and signatures made by the minisign 2.0.0 CLI (cli-ed.key is
;; encrypted with the password "secret"; cli-sl.key is unencrypted).

(def ^:private dir "test/fixtures/")
(defn- fixture [f] (str dir f))
(defn- slurp-fixture [f] (slurp (fixture f)))
(defn- file-bytes [f] (java.nio.file.Files/readAllBytes
                       (java.nio.file.Paths/get (fixture f) (into-array String []))))

(def ^:private official-ed "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")
(def ^:private official-sl "U0ydTozIP3s57PgrY/1q9ZDA1h28+6Yg2Omth5KCXI18cSA/YcLZe3ks")

;; Fast KDF limits for the tests that encrypt keys; minisign reads any limits.
(def ^:private fast-kdf {:opslimit 32768 :memlimit 16777216})

(defn- error-of [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:minisign/error (ex-data e)))))

(deftest official-release-signatures
  (testing "Ed25519 (prehashed)"
    (let [r (m/verify-file official-ed (fixture "minisign-2.0.0.tar.gz")
                           (slurp-fixture "minisign-2.0.0.tar.gz.minisig"))]
      (is (= :prehashed (:format r)))
      (is (= "E7620F1842B4E81F" (:key-id r)))
      (is (str/includes? (:trusted-comment r) "file:minisign-2.0.0.tar.gz"))))
  (testing "SLH-DSA"
    (let [r (m/verify-file official-sl (fixture "minisign-2.0.0.tar.gz")
                           (slurp-fixture "minisign-2.0.0.tar.gz.minisig2"))]
      (is (= :slh-dsa (:format r)))
      (is (= :slh-dsa (:algorithm r)))))
  (testing "in-memory and streaming verification agree"
    (is (m/valid? official-ed (file-bytes "minisign-2.0.0.tar.gz")
                  (slurp-fixture "minisign-2.0.0.tar.gz.minisig")))
    (is (m/valid? official-sl (file-bytes "minisign-2.0.0.tar.gz")
                  (slurp-fixture "minisign-2.0.0.tar.gz.minisig2"))))
  (testing "a different message does not verify"
    (is (not (m/valid? official-ed "not the tarball" (slurp-fixture "minisign-2.0.0.tar.gz.minisig"))))
    (is (not (m/valid? official-sl "not the tarball" (slurp-fixture "minisign-2.0.0.tar.gz.minisig2"))))))

(deftest public-key-encoding
  (doseq [s [official-ed official-sl]]
    (is (= s (m/public-key->string (m/read-public-key s)))))
  (let [pk (m/read-public-key official-ed)]
    (is (= :ed25519 (:algorithm pk)))
    (is (= "E7620F1842B4E81F" (:key-id pk)))
    (is (= official-ed (m/public-key->string (m/read-public-key (m/public-key->file pk)))))
    (is (= "untrusted comment: minisign public key E7620F1842B4E81F"
           (first (str/split-lines (m/public-key->file pk))))))
  (is (= :slh-dsa (:algorithm (m/read-public-key (slurp-fixture "cli-sl.pub")))))
  (is (= :invalid-key (error-of #(m/read-public-key "RWQf6LRCGA9i53ml"))))
  (is (= :invalid-key (error-of #(m/read-public-key "not base64 !!")))))

(deftest minisign-cli-signatures
  (let [ed (slurp-fixture "cli-ed.pub")
        sl (slurp-fixture "cli-sl.pub")]
    (is (= "prehashed by minisign 2.0.0"
           (:trusted-comment (m/verify-file ed (fixture "message.txt") (slurp-fixture "message.txt.minisig")))))
    (is (= "slh-dsa by minisign 2.0.0"
           (:trusted-comment (m/verify-file sl (fixture "message.txt") (slurp-fixture "message.txt.minisig2")))))
    (testing "legacy signatures verify unless refused"
      (is (= :legacy (:format (m/verify ed (slurp-fixture "message.txt")
                                        (slurp-fixture "message.txt.legacy.minisig")))))
      (is (= :legacy-signature
             (error-of #(m/verify ed (slurp-fixture "message.txt")
                                  (slurp-fixture "message.txt.legacy.minisig")
                                  {:allow-legacy? false})))))
    (testing "the wrong key"
      (is (= :algorithm-mismatch
             (error-of #(m/verify sl (slurp-fixture "message.txt") (slurp-fixture "message.txt.minisig")))))
      (is (= :key-id-mismatch
             (error-of #(m/verify official-ed (slurp-fixture "message.txt")
                                  (slurp-fixture "message.txt.minisig"))))))))

(deftest minisign-cli-secret-keys
  (testing "an unencrypted SLH-DSA key"
    (let [sk (m/read-secret-key (slurp-fixture "cli-sl.key"))]
      (is (= (m/public-key->string (m/public-key sk))
             (m/public-key->string (m/read-public-key (slurp-fixture "cli-sl.pub")))))))
  (testing "an encrypted Ed25519 key at minisign's default scrypt limits"
    (let [sk (m/read-secret-key (slurp-fixture "cli-ed.key") {:password "secret"})
          pk (m/read-public-key (slurp-fixture "cli-ed.pub"))]
      (is (= (m/public-key->string pk) (m/public-key->string (m/public-key sk))))
      (is (m/valid? pk "signed here" (m/sign sk "signed here")))))
  (is (= :password-required (error-of #(m/read-secret-key (slurp-fixture "cli-ed.key")))))
  (is (= :wrong-password (error-of #(m/read-secret-key (slurp-fixture "cli-ed.key") {:password "nope"})))))

(deftest round-trips
  (doseq [algorithm [:ed25519 :slh-dsa]]
    (testing algorithm
      (let [{:keys [public-key secret-key]} (m/generate-keypair {:algorithm algorithm})
            sig (m/sign secret-key "hello" {:trusted-comment "tc ünïcode\tok"})]
        (is (= algorithm (:algorithm public-key)))
        (is (re-matches #"[0-9A-F]{16}" (:key-id public-key)))
        (is (= (seq (:public-key public-key)) (seq (:public-key (m/public-key secret-key)))))
        (is (= "tc ünïcode\tok" (:trusted-comment (m/verify public-key "hello" sig))))
        (is (m/valid? public-key (.getBytes "hello" "UTF-8") sig))
        (is (= :verification-failed (error-of #(m/verify public-key "hellO" sig))))
        (testing "secret key files"
          (let [plain (m/read-secret-key (m/secret-key->file secret-key))
                enc   (m/read-secret-key (m/secret-key->file secret-key {:password "pw" :kdf fast-kdf})
                                         {:password "pw"})]
            (doseq [k [plain enc]]
              (is (= (:key-id secret-key) (:key-id k)))
              (is (= (seq (:secret-key secret-key)) (seq (:secret-key k)))))))
        (testing "files stream"
          (let [f (java.io.File/createTempFile "minisign" ".bin")]
            (try
              (spit f (apply str (repeat 20000 "0123456789")))
              (let [sig (m/sign-file secret-key f)]
                (is (str/includes? sig (str "file:" (.getName f))))
                (is (m/verify-file public-key f sig))
                (is (m/valid? public-key (slurp f) sig)))
              (finally (.delete f)))))))))

(deftest legacy-signing
  (let [{:keys [public-key secret-key]} (m/generate-keypair)
        sig (m/sign secret-key "old" {:legacy? true})]
    (is (str/starts-with? (second (str/split-lines sig)) "RW"))   ; "Ed", not "ED" (RU)
    (is (= :legacy (:format (m/verify public-key "old" sig))))))

(deftest tampering
  (let [{:keys [public-key secret-key]} (m/generate-keypair)
        sig (m/sign secret-key "msg" {:trusted-comment "original"})
        swap-tc (str/replace sig "trusted comment: original" "trusted comment: forged")]
    (is (= :comment-verification-failed (error-of #(m/verify public-key "msg" swap-tc))))
    (is (= :invalid-signature (error-of #(m/verify public-key "msg" "garbage"))))
    (is (= :invalid-signature
           (error-of #(m/verify public-key "msg" (str/join "\n" (take 2 (str/split-lines sig))))))))
  (let [{:keys [public-key secret-key]} (m/generate-keypair {:algorithm :slh-dsa})
        sig (m/sign secret-key "msg" {:trusted-comment "original"})
        swap-tc (str/replace sig "trusted comment: original" "trusted comment: forged")]
    ;; an SLH-DSA signature covers the trusted comment directly
    (is (= :verification-failed (error-of #(m/verify public-key "msg" swap-tc))))))

(deftest comment-validation
  (let [{:keys [secret-key]} (m/generate-keypair)]
    (is (= :invalid-comment (error-of #(m/sign secret-key "m" {:trusted-comment "a\nb"}))))
    (is (= :invalid-comment (error-of #(m/sign secret-key "m" {:comment "a\nb"}))))
    (is (= :invalid-comment (error-of #(m/sign secret-key "m" {:trusted-comment (apply str (repeat 9000 "x"))}))))))

(deftest key-validation
  (let [{:keys [public-key secret-key]} (m/generate-keypair)
        short-sk (assoc secret-key :secret-key (byte-array 32))
        sig (m/sign secret-key "m")]
    (testing "a wrong-sized secret key is refused before reaching C"
      (is (= :invalid-key (error-of #(m/sign short-sk "m"))))
      (is (= :invalid-key (error-of #(m/sign (assoc short-sk :algorithm :slh-dsa) "m"))))
      (is (= :invalid-key (error-of #(m/public-key short-sk))))
      (is (= :invalid-key (error-of #(m/secret-key->file short-sk)))))
    (testing "malformed public keys"
      (is (= :invalid-key (error-of #(m/public-key->string (assoc public-key :public-key (byte-array 31))))))
      (is (= :invalid-key (error-of #(m/verify (dissoc public-key :key-id) "m" sig))))
      (is (= :invalid-key (error-of #(m/verify (assoc public-key :key-id 'ABCDEF0123456789) "m" sig))))
      (is (= :invalid-key (error-of #(m/verify nil "m" sig))))
      (is (false? (m/valid? (dissoc public-key :key-id) "m" sig))))
    (testing "a lower-case key id still verifies"
      (is (m/valid? (update public-key :key-id str/lower-case) "m" sig)))))

(defn- le64-bytes [n] (byte-array (map #(unchecked-byte (bit-shift-right n (* 8 %))) (range 8))))

(defn- with-kdf-limits
  "The .key file contents S with its opslimit and memlimit fields replaced."
  [s opslimit memlimit]
  (let [[c line] (str/split-lines s)
        b (.decode (java.util.Base64/getDecoder) ^String line)]
    (System/arraycopy (le64-bytes opslimit) 0 b 38 8)
    (System/arraycopy (le64-bytes memlimit) 0 b 46 8)
    (str c "\n" (.encodeToString (java.util.Base64/getEncoder) b) "\n")))

(deftest kdf-limits
  (let [{:keys [secret-key]} (m/generate-keypair)
        f (m/secret-key->file secret-key {:password "pw" :kdf fast-kdf})]
    (testing "key files asking for absurd scrypt limits are refused without running scrypt"
      (is (= :invalid-key (error-of #(m/read-secret-key (with-kdf-limits f -1 16777216) {:password "pw"}))))
      (is (= :invalid-key (error-of #(m/read-secret-key (with-kdf-limits f (bit-shift-left 1 40) 16777216)
                                                        {:password "pw"}))))
      (is (= :invalid-key (error-of #(m/read-secret-key (with-kdf-limits f 32768 (bit-shift-left 1 40))
                                                        {:password "pw"})))))
    (testing "out-of-range :kdf options"
      (is (= :invalid-kdf (error-of #(m/secret-key->file secret-key {:password "pw" :kdf {:opslimit 1}}))))
      (is (= :invalid-kdf (error-of #(m/secret-key->file secret-key
                                                         {:password "pw"
                                                          :kdf (assoc fast-kdf :memlimit (bit-shift-left 1 40))})))))))

(deftest spitting-secret-keys
  (let [{:keys [secret-key]} (m/generate-keypair)
        s (m/secret-key->file secret-key)
        dir (java.io.File/createTempFile "minisign" "")
        _ (.delete dir)
        path (str dir "/sub/my.key")]
    (try
      (m/spit-secret-key path s)
      (is (= s (slurp path)))
      (is (= "rw-------" (babashka.fs/posix->str (babashka.fs/posix-file-permissions path))))
      (is (= :key-file-exists (error-of #(m/spit-secret-key path "other"))))
      (is (= s (slurp path)))
      (m/spit-secret-key path "replaced" {:overwrite? true})
      (is (= "replaced" (slurp path)))
      (is (= "rw-------" (babashka.fs/posix->str (babashka.fs/posix-file-permissions path))))
      (finally (babashka.fs/delete-tree dir)))))
