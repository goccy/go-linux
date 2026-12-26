package oci_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	linux "github.com/goccy/go-linux"
	"github.com/goccy/go-linux/internal/ocitest"
	"github.com/goccy/go-linux/oci"
)

// Load and Pull take the variant Options.Platform asks for; without one,
// arm64's before amd64's.
func TestPlatformOfAnImageWithSeveralVariants(t *testing.T) {
	arm64, amd64 := plainImage(t, ocitest.ARM64, "for arm64"), plainImage(t, ocitest.AMD64, "for amd64")
	both := map[string]*built{"linux/amd64": amd64, "linux/arm64": arm64}
	index, blobs := ocitest.Index(t, both)
	repository := map[string][]byte{"team/app/manifests/v1": index}
	for d, blob := range blobs {
		repository["team/app/manifests/"+d], repository["team/app/blobs/"+d] = blob, blob
	}
	host := serveContent(t, repository)
	layout := ocitest.Layout(t, both)
	docker := dockerArchive(t, ocitest.AMD64, ocitest.ARM64)

	for _, c := range []struct {
		platform     oci.Platform
		architecture linux.Architecture
	}{
		{"", linux.ARM64}, {oci.LinuxARM64, linux.ARM64}, {oci.LinuxAMD64, linux.AMD64},
	} {
		// One cache for all: the variants of an image are kept apart.
		opts := options(t)
		opts.Platform = c.platform
		for name, from := range map[string]func() (*oci.Image, error){
			"a layout":         func() (*oci.Image, error) { return oci.Load(layout, opts) },
			"a docker archive": func() (*oci.Image, error) { return oci.Load(docker, opts) },
			"a registry":       func() (*oci.Image, error) { return oci.Pull(context.Background(), host+"/team/app:v1", opts) },
		} {
			image, err := from()
			if err != nil {
				t.Errorf("platform %q of %s: %v", c.platform, name, err)
				continue
			}
			if got := image.Config().Architecture; got != c.architecture {
				t.Errorf("platform %q of %s: the variant for %s", c.platform, name, got)
			}
			// The file WriteTo writes says it too.
			var file bytes.Buffer
			if _, err := image.WriteTo(&file); err != nil {
				t.Fatal(err)
			}
			if again, err := oci.Read(bytes.NewReader(file.Bytes())); err != nil || again.Config().Architecture != c.architecture {
				t.Errorf("platform %q of %s, written and read: %v, %v", c.platform, name, again, err)
			}
			closeNow(t, image)
		}
	}
}

// An image for amd64 alone is taken unless arm64's is asked for, also
// when the cache has it already.
func TestPlatformOfAnImageForAMD64Alone(t *testing.T) {
	image := plainImage(t, ocitest.AMD64, "for amd64")
	named := ocitest.Layout(t, map[string]*built{"linux/amd64": image})
	unnamed := layoutOf(t, indexOf(t, descriptorOf(image.Manifest, "")), image.Blobs)
	opts := options(t)
	for _, layout := range []string{named, unnamed} {
		if got := load(t, layout, opts).Config().Architecture; got != linux.AMD64 {
			t.Errorf("the variant taken is for %q", got)
		}
		asked := opts
		asked.Platform = oci.LinuxARM64
		if image, err := oci.Load(layout, asked); !errors.Is(err, oci.ErrPlatform) {
			if err == nil {
				closeNow(t, image)
			}
			t.Errorf("arm64's variant of an image without one: %v, want ErrPlatform", err)
		} else if !strings.Contains(err.Error(), "linux/arm64") {
			t.Errorf("the error does not name the platform: %v", err)
		}
	}
}

func TestPlatformNoMachineRuns(t *testing.T) {
	opts := options(t)
	opts.Platform = "windows/amd64"
	if image, err := oci.Load(t.TempDir(), opts); err == nil || !strings.Contains(err.Error(), `"windows/amd64"`) {
		t.Errorf("Load for windows/amd64: %v, %v", image, err)
	}
	if image, err := oci.Pull(context.Background(), "alpine", opts); err == nil || !strings.Contains(err.Error(), `"windows/amd64"`) {
		t.Errorf("Pull for windows/amd64: %v, %v", image, err)
	}
}

// dockerArchive is an archive in Docker's older format, as a directory,
// with an image for each configuration.
func dockerArchive(t *testing.T, configs ...ocitest.Config) string {
	t.Helper()
	files := map[string][]byte{"layer.tar": ocitest.Layer(t, ocitest.File("content", "x\n", 0o644))}
	var manifest []map[string]any
	for _, c := range configs {
		name := c.Architecture + ".json"
		files[name] = mustJSON(t, c)
		manifest = append(manifest, map[string]any{"Config": name, "Layers": []string{"layer.tar"}})
	}
	files["manifest.json"] = mustJSON(t, manifest)
	return directoryOf(t, files)
}
