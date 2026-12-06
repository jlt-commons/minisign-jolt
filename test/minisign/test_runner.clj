(ns minisign.test-runner
  (:require [clojure.test :as t]
            minisign.core-test))

(defn -main [& _]
  (let [{:keys [fail error]} (t/run-tests 'minisign.core-test)]
    (System/exit (if (zero? (+ fail error)) 0 1))))
