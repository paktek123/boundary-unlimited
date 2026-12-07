// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"bytes"
	"testing"
	"time"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy/ssh/injectauth"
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
	var received bytes.Buffer
	stdout, err := sess.StdoutPipe()
	require.NoError(t, err)
	stderr, err := sess.StderrPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Start("hello"))
	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		buf := make([]byte, 4096)
		for _, r := range []func([]byte) (int, error){stdout.Read, stderr.Read} {
			for {
				n, err := r(buf)
				received.Write(buf[:n])
				if err != nil {
					break
				}
			}
		}
	}()
	select {
	case <-copyDone:
	case <-time.After(5 * time.Second):
	}
	_ = sess.Close()
	assert.EqualValues(t, 1, pt.authTrys.Load(), "the injected password must be used upstream exactly once")
	assert.NotContains(t, received.String(), testUpstreamPass)
	client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleSession did not return")
	}
}
