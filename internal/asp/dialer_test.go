package asp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestDialerWritesFixedFrame 检查客户端写出的认证帧与协议向量一致。
func TestDialerWritesFixedFrame(t *testing.T) {
	spec := mustSpec(t, "sha3-512")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	now := time.Unix(1700000000, 0)
	salt := testSalt(5)

	dialer, err := NewDialer(DialerOptions{
		Hash:                  spec,
		Identity:              identity,
		HandshakeTotalTimeout: time.Second,
		Now: func() time.Time {
			return now
		},
		Random: bytes.NewReader(salt[:]),
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		done <- dialer.authenticate(context.Background(), clientConn)
	}()

	_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var raw [AuthFrameSize]byte
	if _, err := io.ReadFull(serverConn, raw[:]); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	expected := makeFrame(spec, identity, salt, unixSeconds(now))
	if raw != expected {
		t.Fatalf("frame mismatch:\n got: %x\nwant: %x", raw, expected)
	}
	if err := <-done; err != nil {
		t.Fatalf("authenticate returned error: %v", err)
	}
}

// TestDialContextAuthenticates 检查 DialContext 完成认证并可发送应用数据。
func TestDialContextAuthenticates(t *testing.T) {
	spec := mustSpec(t, "sha3-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()

		var raw [AuthFrameSize]byte
		if _, err := io.ReadFull(conn, raw[:]); err != nil {
			serverResult <- err
			return
		}
		frame, err := parseAuthFrame(raw[:])
		if err != nil {
			serverResult <- err
			return
		}
		if frame.userID != identity.UserID {
			serverResult <- errors.New("unexpected user id")
			return
		}
		publicMessage := buildPublicMessage(frame.salt, frame.timestamp, frame.userID)
		expected := computeAuthHMAC(spec, identity.Secret, publicMessage)
		if !hmac.Equal(expected[:], frame.authHMAC[:]) {
			serverResult <- errors.New("auth hash mismatch")
			return
		}
		if binary.BigEndian.Uint64(raw[timestampOffset:userIDOffset]) != frame.timestamp {
			serverResult <- errors.New("timestamp field mismatch")
			return
		}

		payload := make([]byte, len("ping"))
		if _, err := io.ReadFull(conn, payload); err != nil {
			serverResult <- err
			return
		}
		if string(payload) != "ping" {
			serverResult <- errors.New("unexpected payload")
			return
		}
		if _, err := conn.Write([]byte("pong")); err != nil {
			serverResult <- err
			return
		}
		serverResult <- nil
	}()

	dialer, err := NewDialer(DialerOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		Hash:                  spec,
		Identity:              identity,
		HandshakeTotalTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}

	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	response := make([]byte, len("pong"))
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(response) != "pong" {
		t.Fatalf("response = %q, want pong", response)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("server error: %v", err)
	}
}
