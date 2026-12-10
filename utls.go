package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// helloRetryRequestRandom is the RFC 8446 magic value in ServerHello.Random.
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// recordingConn keeps the first bytes that the server sends. The HRR magic
// is in the first ServerHello, so a small limit is enough.
type recordingConn struct {
	net.Conn
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.buf.Len() < c.limit {
			remain := c.limit - c.buf.Len()
			if n < remain {
				remain = n
			}
			c.buf.Write(p[:remain])
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) captured() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]byte, c.buf.Len())
	copy(out, c.buf.Bytes())
	return out
}

// utlsChromeHandshake simulates an Xray REALITY client with a Chrome
// ClientHello. It records the raw server bytes so an HRR can be detected even
// when uTLS completes the handshake after a retry.
func utlsChromeHandshake(ctx context.Context, ip net.IP, port int, domain string, timeout time.Duration) (bool, utls.ConnectionState, error, int64) {
	var state utls.ConnectionState
	start := time.Now()

	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialAddr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(hctx, "tcp", dialAddr)
	if err != nil {
		return false, state, err, time.Since(start).Milliseconds()
	}
	defer raw.Close()

	rec := &recordingConn{Conn: raw, limit: 16384}
	config := &utls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS13,
	}

	uconn := utls.UClient(rec, config, utls.HelloChrome_Auto)
	handshakeErr := uconn.HandshakeContext(hctx)
	rttMs := time.Since(start).Milliseconds()

	hrr := bytes.Contains(rec.captured(), hrrRandom)
	if handshakeErr == nil {
		state = uconn.ConnectionState()
	}
	return hrr, state, handshakeErr, rttMs
}

// verifyCertificate checks the leaf against the system roots, the intermediate
// certificates, and the domain name.
func verifyCertificate(certs []*x509.Certificate, domain string) error {
	if len(certs) == 0 {
		return errors.New("no peer certificate")
	}
	options := x509.VerifyOptions{
		DNSName:       domain,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		options.Intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(options)
	return err
}
