// TLS servers for the tests in src/tls.rs and the client's
// src/hbbs_http/http_client.rs. Prints "<name> <port>" for each listener, then
// "ready", and ends when stdin closes. Every request gets an empty 200.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	certs := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}

	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	quiet := log.New(io.Discard, "", 0)
	for name, config := range map[string]*tls.Config{
		"default": {},
		"hybrid":  {CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
		"x25519":  {CurvePreferences: []tls.CurveID{tls.X25519}},
		"p256":    {CurvePreferences: []tls.CurveID{tls.CurveP256}},
		"tls12":   {MaxVersion: tls.VersionTLS12},
	} {
		config.Certificates = certs
		listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
		if err != nil {
			log.Fatal(err)
		}
		go (&http.Server{Handler: ok, ErrorLog: quiet}).Serve(listener)
		fmt.Println(name, listener.Addr().(*net.TCPAddr).Port)
	}
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
}
