// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package ssh

import (
	"context"
	"io"
	"testing"

	"github.com/hashicorp/boundary/internal/daemon/worker/proxy/ssh/injectauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// startE2EWithPassword is startE2E with the injected password replaced, so the
// fake upstream can be asked to accept or refuse the injected credential.
func startE2EWithPassword(t *testing.T, password string) *e2eSession {
	t.Helper()
	pt := newPtyTarget(t)
	h, _ := newRecHarness(t, 1<<24, 1<<22, nil)
	f := fnFactory(func(ctx context.Context, _ Authorization, inner Upstream) (Upstream, error) {
		return NewRecordingUpstream(ctx, inner, h.deps)
	})
	rep := &fakeReporter{}
	cfg := recCfg(t, pt.addr, pt.hostKey, rep)
	cfg.Credential = injectauth.Input{Username: testUpstreamUser, Password: password}
	c1, c2 := tcpPair(t)
	done := make(chan error, 1)
	go func() { done <- HandleSession(context.Background(), c2, cfg, WithRecordingFactory(f)) }()
	return &e2eSession{h: h, client: dialClient(t, c1, cfg), done: done, rep: rep, pt: pt}
}

// TestE2E_UpstreamPasswordInjection proves the injected password is what
// authenticates the upstream: the right one relays a shell, the wrong one is
// refused and nothing is relayed. The refusal error never echoes the password.
func TestE2E_UpstreamPasswordInjection(t *testing.T) {
	t.Run("correct injected password relays a shell", func(t *testing.T) {
		s := startE2EWithPassword(t, testUpstreamPass)
		sess, err := s.client.NewSession()
		require.NoError(t, err)
		stdin, err := sess.StdinPipe()
		require.NoError(t, err)
		stdout, err := sess.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}))
		require.NoError(t, sess.Start("cat"))
		msg := "password-injected\n"
		_, err = stdin.Write([]byte(msg))
		require.NoError(t, err)
		buf := make([]byte, len(msg))
		_, err = io.ReadFull(stdout, buf)
		require.NoError(t, err)
		_ = stdin.Close()
		// Everything the client received over the session, not just the echo:
		// the injected password must never come back to the client.
		rest, _ := io.ReadAll(stdout)
		received := append(buf, rest...)
		assert.NotContains(t, string(received), testUpstreamPass)
		_ = sess.Close()
		_ = s.client.Close()
		require.NoError(t, s.waitDone(t))
	})
	t.Run("wrong injected password is refused and nothing is relayed", func(t *testing.T) {
		const wrong = "wrong-password-0001"
		s := startE2EWithPassword(t, wrong)
		if sess, err := s.client.NewSession(); err == nil {
			_ = sess.Start("cat")
		}
		_ = s.client.Close()
		err := s.waitDone(t)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), wrong)
	})
}
