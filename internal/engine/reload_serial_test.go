package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"smartproxy/internal/config"
)

// ReloadConfig publishes multiple runtime components sequentially; overlapping
// calls (admin save + fsnotify debounce) would interleave those updates and let
// an older config win. The engine-level mutex must serialize the whole call.
func TestEngineReloadConfig_SerializedByMutex(t *testing.T) {
	dir := t.TempDir()
	acl := filepath.Join(dir, "acl.txt")
	chn := filepath.Join(dir, "chnroute.txt")
	if err := os.WriteFile(acl, []byte("allow port 80\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chn, []byte("10.0.0.0/8\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origCfg := config.DefaultConfig()
	origCfg.Routing.ACLFile = acl
	origCfg.Routing.ChnrouteFile = chn

	eng, err := New(origCfg, dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Stop()

	newCfg := config.DefaultConfig()
	newCfg.Routing.ACLFile = acl
	newCfg.Routing.ChnrouteFile = chn

	eng.reloadMu.Lock()
	done := make(chan error, 1)
	go func() { done <- eng.ReloadConfig(newCfg, dir) }()

	select {
	case err := <-done:
		eng.reloadMu.Unlock()
		t.Fatalf("ReloadConfig returned while reloadMu was held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	eng.reloadMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ReloadConfig: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReloadConfig did not finish after reloadMu was released")
	}
}
