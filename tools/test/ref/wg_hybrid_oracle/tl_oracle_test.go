// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)

package device

// tinylink oracle: the unmodified upstream responder consumes an INIT built
// by tinylink's C initiator and answers it. Driven by TL_IN / TL_OUT (JSON).

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

type tlIn struct {
	RespPriv string `json:"resp_priv"`
	InitPub  string `json:"init_pub"`
	PSK      string `json:"psk"`
	Hybrid   bool   `json:"hybrid"`
	Init     string `json:"init"`
}

type tlOut struct {
	Accepted bool   `json:"accepted"`
	Why      string `json:"why,omitempty"`
	Response string `json:"response,omitempty"`
	Key1     string `json:"key1,omitempty"` // initiator send
	Key2     string `json:"key2,omitempty"` // initiator recv
	Retry    bool   `json:"retry"`
}

func tlHex(t *testing.T, s string, n int) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || (n >= 0 && len(b) != n) {
		t.Fatalf("bad hex (%d bytes, want %d): %v", len(b), n, err)
	}
	return b
}

func TestTLOracle(t *testing.T) {
	inPath, outPath := os.Getenv("TL_IN"), os.Getenv("TL_OUT")
	if inPath == "" {
		t.Skip("TL_IN not set")
	}
	raw, err := os.ReadFile(inPath)
	assertNil(t, err)
	var cases []tlIn
	assertNil(t, json.Unmarshal(raw, &cases))
	outs := make([]tlOut, 0, len(cases))
	for _, in := range cases {
		outs = append(outs, tlOne(t, in))
	}
	enc, err := json.MarshalIndent(outs, "", " ")
	assertNil(t, err)
	assertNil(t, os.WriteFile(outPath, enc, 0o644))
}

func tlOne(t *testing.T, in tlIn) (out tlOut) {
	var sk NoisePrivateKey
	copy(sk[:], tlHex(t, in.RespPriv, 32))
	var ipk NoisePublicKey
	copy(ipk[:], tlHex(t, in.InitPub, 32))
	packet := tlHex(t, in.Init, -1)

	dev := NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), NewLogger(LogLevelError, ""))
	defer dev.Close()
	assertNil(t, dev.SetPrivateKey(sk))
	peer, err := dev.NewPeer(ipk)
	assertNil(t, err)
	copy(peer.handshake.presharedKey[:], tlHex(t, in.PSK, 32))
	peer.SetHybridHandshake(in.Hybrid)
	peer.Start()

	if len(packet) != MessageInitiationSize && len(packet) != MessageHybridInitiationSize {
		out.Why = "size"
		return
	}
	if !dev.cookieChecker.CheckMAC1(packet) {
		out.Why = "mac1"
		return
	}
	var msg MessageInitiation
	if err := msg.unmarshal(packet); err != nil {
		out.Why = "unmarshal: " + err.Error()
		return
	}
	out.Retry = msg.IsRetry
	if dev.ConsumeMessageInitiation(&msg, &initAwareEP{}) == nil {
		out.Why = "consume"
		return
	}
	resp, err := dev.CreateMessageResponse(peer)
	assertNil(t, err)
	if resp.HasKEM {
		resp.IsRetry = msg.IsRetry // send.go SendHandshakeResponse
	}
	sz := MessageResponseSize
	if resp.HasKEM {
		sz = MessageHybridResponseSize
	}
	buf := make([]byte, sz)
	assertNil(t, resp.marshal(buf))
	peer.cookieGenerator.AddMacs(buf)

	// noise-protocol.go BeginSymmetricSession, responder branch:
	// KDF2(&recvKey, &sendKey, chainKey, nil) -> first = initiator's send key.
	var k1, k2 [32]byte
	peer.handshake.mutex.RLock()
	KDF2(&k1, &k2, peer.handshake.chainKey[:], nil)
	peer.handshake.mutex.RUnlock()
	assertNil(t, peer.BeginSymmetricSession())

	out.Accepted = true
	out.Response = hex.EncodeToString(buf)
	out.Key1 = hex.EncodeToString(k1[:])
	out.Key2 = hex.EncodeToString(k2[:])
	return
}
