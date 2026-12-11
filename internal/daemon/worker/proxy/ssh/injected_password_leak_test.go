// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/daemon/worker/proxy/ssh/injectauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestHandleSession_InjectedPasswordNeverReachesClient runs a client that
// presents no credential. The worker must authenticate upstream with the
// injected password, and the plaintext password must not appear in any byte
// the client receives.
func TestHandleSession_InjectedPasswordNeverReachesClient(t *testing.T) {
	pt := newPasswordTarget(t)
	client, done := startHandle(t, SessionConfig{
		Authorization: okAuth(),
		ClientHostKey: newSigner(t),
		UpstreamAddr:  pt.addr,
		Credential:    injectauth.Input{Username: testUpstreamUser, Password: testUpstreamPass},
		HostKeys:      pinned(pt.hostKey),
	})
	sess, err := client.NewSession()
	require.NoError(t, err)
	stdin, err := sess.StdinPipe()
	require.NoError(t, err)
	stdout, err := sess.StdoutPipe()
	require.NoError(t, err)
	stderr, err := sess.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Start("hello"))

	// The fake upstream echoes stdin, so bytes really flow back to the client.
	const payload = "liveness-payload"
	_, err = stdin.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, stdin.Close())

	var received bytes.Buffer
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range []io.Reader{stdout, stderr} {
		wg.Add(1)
		go func(r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 4096)
			for {
				n, err := r.Read(buf)
				mu.Lock()
				received.Write(buf[:n])
				mu.Unlock()
				if err != nil {
					return
				}
			}
		}(r)
	}
	readDone := make(chan struct{})
	go func() { wg.Wait(); close(readDone) }()
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
		t.Fatal("client streams did not reach EOF")
	}
	_ = sess.Close()
	mu.Lock()
	got := received.String()
	mu.Unlock()
	// The echoed payload must arrive: this shows the NotContains check is live.
	assert.Contains(t, got, payload)
	assert.NotContains(t, got, testUpstreamPass)
	assert.EqualValues(t, 1, pt.authTrys.Load(), "the injected password must be used upstream exactly once")
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleSession did not return")
	}
}
