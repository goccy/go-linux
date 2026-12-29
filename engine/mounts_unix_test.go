//go:build linux || darwin

package engine_test

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A FIFO is neither a directory nor a regular file, so bind mounts
// refuse it; a symbolic link to a regular file is followed as docker
// does.
func TestBindMountSpecialFileAndSymlink(t *testing.T) {
	d := serve(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	if status, answer := d.do("POST", "/containers/create", map[string]any{
		"Image":      d.image,
		"HostConfig": map[string]any{"Mounts": []map[string]any{{"Type": "bind", "Source": fifo, "Target": "/pipe"}}},
	}); status != http.StatusBadRequest {
		t.Errorf("mount of a FIFO: status %d: %s", status, answer)
	}
	id := d.create("fifo-bind", map[string]any{
		"Cmd":        []string{"true"},
		"HostConfig": map[string]any{"Binds": []string{fifo + ":/pipe"}},
	})
	if status, answer := d.do("POST", "/containers/"+id+"/start", nil); status != http.StatusBadRequest {
		t.Errorf("bind of a FIFO at start: status %d: %s", status, answer)
	}
	d.ask("DELETE", "/containers/"+id, nil, nil)

	realFile := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realFile, []byte("via-link\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	linked := d.create("symlink-bind", map[string]any{
		"Cmd":        []string{"cat /fixture"},
		"HostConfig": map[string]any{"Mounts": []map[string]any{{"Type": "bind", "Source": link, "Target": "/fixture", "ReadOnly": true}}},
	})
	d.ask("POST", "/containers/"+linked+"/start", nil, nil)
	if code := d.wait(linked); code != 0 {
		t.Fatalf("symlink bind container exit: %d", code)
	}
	if stdout, stderr := d.logs(linked); stdout != "via-link\n" {
		t.Errorf("symlink bind output: %q, %q", stdout, stderr)
	}
	d.ask("DELETE", "/containers/"+linked, nil, nil)
}
