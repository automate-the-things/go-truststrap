// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// envLockChild tells a child process of these tests what to do.
	envLockChild = "TRUSTSTRAP_TEST_LOCK_CHILD"

	// secondStartHeadStart is how long the second start runs before the first
	// goes on. Without the lock it ends well within it.
	secondStartHeadStart = 300 * time.Millisecond

	secondStartLimit = 20 * time.Second
)

// startPin loads or makes the identity and returns its pin.
func startPin(certFile, keyFile string) (string, error) {
	cert, key, err := startIdentity(certFile, keyFile)
	if err != nil {
		return "", err
	}
	defer key.Destroy()
	return pinOf(cert), nil
}

type startResult struct {
	pin string
	err error
}

func goStart(certFile, keyFile string) <-chan startResult {
	done := make(chan startResult, 1)
	go func() {
		pin, err := startPin(certFile, keyFile)
		done <- startResult{pin, err}
	}()
	return done
}

func waitStart(t *testing.T, done <-chan startResult) startResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(secondStartLimit):
		t.Fatal("the start did not end")
		return startResult{}
	}
}

// diskPin requires a certificate and key that match, and returns their pin.
func diskPin(t *testing.T, certFile, keyFile string) string {
	t.Helper()
	cert, key, err := loadIdentity(certFile, keyFile)
	require.NoError(t, err)
	key.Destroy()
	return pinOf(cert)
}

// The second start begins when the first has published its key and not yet its
// certificate. Whether the first then succeeds or takes its key back, each start
// that succeeds has the identity that is on disk.
func TestFirstStart_SecondOneWaitsForTheFirst(t *testing.T) {
	for name, firstFails := range map[string]bool{"first succeeds": false, "first fails": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
			keyPublished, goOn := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			replaceHook(t, &publishFile, func(staged, path string) error {
				call := calls.Add(1)
				if call == 2 && firstFails {
					return errStep
				}
				err := publishNew(staged, path)
				if call == 1 {
					close(keyPublished)
					<-goOn
				}
				return err
			})

			first := goStart(certFile, keyFile)
			<-keyPublished
			second := goStart(certFile, keyFile)
			time.Sleep(secondStartHeadStart)
			close(goOn)

			one, two := waitStart(t, first), waitStart(t, second)
			require.NoError(t, two.err)
			assert.Equal(t, two.pin, diskPin(t, certFile, keyFile))
			if firstFails {
				require.ErrorIs(t, one.err, errStep)
			} else {
				require.NoError(t, one.err)
				assert.Equal(t, two.pin, one.pin)
			}
			assert.ElementsMatch(t, []string{"a.crt", "a.key"}, fileNames(t, dir))
		})
	}
}

// TestLockChild is the other process of the tests below. It works on its working
// directory, and does nothing in a normal run.
func TestLockChild(t *testing.T) {
	switch os.Getenv(envLockChild) {
	case "":
		t.Skip("runs only as a child process")
	case "stop after the key":
		publishFile = func(staged, path string) error {
			if err := publishNew(staged, path); err != nil {
				return err
			}
			_, _ = os.Stdout.WriteString("key published\n")
			select {} // until the parent kills this process
		}
	}
	pin, err := startPin("a.crt", "a.key")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile("pin-"+pin, nil, 0o600))
}

func lockChild(t *testing.T, dir, what string) *exec.Cmd {
	t.Helper()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLockChild$") //#nosec G204 G702 -- this test binary
	child.Dir = dir
	child.Env = append(os.Environ(), envLockChild+"="+what)
	return child
}

// A process that is killed while it holds the lock lets the next start go on,
// which completes the identity with the key that is there.
func TestFirstStart_KilledHolderReleasesTheLock(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	holder := lockChild(t, dir, "stop after the key")
	out, err := holder.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, holder.Start())
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "key published\n", line)
	before, err := os.ReadFile(keyFile)
	require.NoError(t, err)

	second := goStart(certFile, keyFile)
	select {
	case result := <-second:
		t.Fatalf("the start did not wait for the holder: %+v", result)
	case <-time.After(secondStartHeadStart):
	}
	require.NoError(t, holder.Process.Signal(syscall.SIGKILL))
	require.Error(t, holder.Wait())

	result := waitStart(t, second)
	require.NoError(t, result.err)
	assert.Equal(t, result.pin, diskPin(t, certFile, keyFile))
	assertContent(t, keyFile, string(before))
}

// First starts of several processes at once end with one identity.
func TestFirstStart_ManyProcessesShareOneIdentity(t *testing.T) {
	const processes = 8
	dir := t.TempDir()
	children := make([]*exec.Cmd, processes)
	for i := range children {
		children[i] = lockChild(t, dir, "start")
		require.NoError(t, children[i].Start())
	}
	for _, child := range children {
		require.NoError(t, child.Wait())
	}
	pin := diskPin(t, filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))
	assert.ElementsMatch(t, []string{"a.crt", "a.key", "pin-" + pin}, fileNames(t, dir))
}

// The wait for the lock ends with the context, and nothing is written.
func TestPrepareIdentity_WaitEndsWithTheContext(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockDir(t.Context(), dir)
	require.NoError(t, err)
	defer unlock()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = prepareIdentity(ctx, filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key"))
	require.ErrorIs(t, err, ErrIdentityBusy)
	require.ErrorIs(t, err, context.Canceled)
	assertNoFiles(t, dir)
}

// The lock is free after a start that loaded its files, and after one that
// failed before it wrote any.
func TestRunServe_FreesTheIdentityLock(t *testing.T) {
	dir := serveFixture(t)
	requireFree := func() {
		t.Helper()
		lock, err := tryLockDir(dir)
		require.NoError(t, err)
		require.NoError(t, lock.Close())
	}
	setListenFlag(t, occupiedAddr(t))
	require.ErrorIs(t, runServe(serveCmd, nil), ErrServerStart)
	requireFree()

	for range 2 { // makes the files, then loads them
		_, stop := startServe(t)
		requireFree()
		require.NoError(t, stop())
	}
}

// Files in a directory that cannot be locked are loaded, and none are made or
// completed there.
func TestFindIdentity_WithoutTheLock(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	_, err := findIdentity(certFile, keyFile, errStep)
	require.ErrorIs(t, err, ErrKeyGeneration)
	require.ErrorIs(t, err, errStep)
	assertNoFiles(t, dir)

	pin, err := startPin(certFile, keyFile)
	require.NoError(t, err)
	id, err := findIdentity(certFile, keyFile, errStep)
	require.NoError(t, err)
	id.key.Destroy()
	assert.Equal(t, pin, pinOf(id.cert))
	assert.Nil(t, id.complete)

	require.NoError(t, os.Rename(certFile, filepath.Join(dir, stagedCertPrefix(certFile)+"1")))
	_, err = findIdentity(certFile, keyFile, errStep)
	require.ErrorIs(t, err, ErrCertificateLoad)
	require.ErrorIs(t, err, errStep)
}
