// Go adapter: answers difftest requests (difftest/HARNESS.md) with Go's standard library.
//
// Build:  GOTOOLCHAIN=local go build -o adapter .      (Go 1.27 or later, for crypto/mldsa)
// Run:    ADAPTER=difftest/adapters/go-stdlib/adapter difftest/run.sh mlkem
//
// Copy this file to start an adapter for a Go library. Go's crypto/mlkem keeps decapsulation
// keys as 64-byte seeds and crypto/mldsa keeps private keys as 32-byte seeds, so the ops that
// need the expanded FIPS 203 dk or FIPS 204 sk answer UNSUPPORTED. That leaves ML-KEM-768 and
// ML-KEM-1024 encapsulation and the encapsulation-key check, and ML-DSA verification of the
// external pure interface. An adapter that answers UNSUPPORTED must say so in its notes: those
// ACVP groups were not tested.
package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func encaps(param string, ek, m []byte) (string, error) {
	switch param {
	case "ML-KEM-768":
		k, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return "", err
		}
		key, ct, err := mlkemtest.Encapsulate768(k, m)
		return hex.EncodeToString(ct) + hex.EncodeToString(key), err
	case "ML-KEM-1024":
		k, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return "", err
		}
		key, ct, err := mlkemtest.Encapsulate1024(k, m)
		return hex.EncodeToString(ct) + hex.EncodeToString(key), err
	}
	return "UNSUPPORTED " + param, nil
}

func ekValid(param string, ek []byte) string {
	var err error
	switch param {
	case "ML-KEM-768":
		_, err = mlkem.NewEncapsulationKey768(ek)
	case "ML-KEM-1024":
		_, err = mlkem.NewEncapsulationKey1024(ek)
	default:
		return "UNSUPPORTED " + param
	}
	if err != nil {
		return "0"
	}
	return "1"
}

func mldsaParams(name string) (mldsa.Parameters, bool) {
	switch name {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), true
	case "ML-DSA-65":
		return mldsa.MLDSA65(), true
	case "ML-DSA-87":
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

func run(op, param string, a map[string]string) string {
	h := func(k string) []byte { b, _ := hex.DecodeString(a[k]); return b }
	switch op {
	case "mlkem.encaps":
		out, err := encaps(param, h("ek"), h("m"))
		if err != nil {
			return "REJECTED " + err.Error()
		}
		return out
	case "mlkem.ekcheck":
		return ekValid(param, h("ek"))
	case "mldsa.verify":
		if a["iface"] != "external" || a["ph"] != "" {
			return "UNSUPPORTED internal or pre-hash interface"
		}
		p, ok := mldsaParams(param)
		if !ok {
			return "UNSUPPORTED " + param
		}
		pk, err := mldsa.NewPublicKey(p, h("pk"))
		if err != nil {
			return "0"
		}
		if mldsa.Verify(pk, h("msg"), h("sig"), &mldsa.Options{Context: string(h("ctx"))}) != nil {
			return "0"
		}
		return "1"
	}
	return "UNSUPPORTED " + op
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<24)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		f := strings.SplitN(in.Text(), "\t", 3)
		a := map[string]string{}
		if len(f) == 3 {
			for _, kv := range strings.Split(f[2], ",") {
				if k, v, ok := strings.Cut(kv, "="); ok {
					a[k] = v
				}
			}
		}
		fmt.Fprintln(out, run(f[0], f[1], a))
	}
}
