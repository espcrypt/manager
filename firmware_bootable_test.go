package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func appWithDescriptor(ok bool) []byte {
	app := make([]byte, 0x400)
	app[0] = 0xE9 // image header magic
	if ok {
		binary.LittleEndian.PutUint32(app[32:], 0xABCD5432)
	} else {
		binary.LittleEndian.PutUint32(app[32:], 0x12345678)
	}
	return app
}

func TestHasAppDescriptor(t *testing.T) {
	if !hasAppDescriptor(appWithDescriptor(true)) {
		t.Fatal("image with app descriptor reported as not bootable")
	}
	if hasAppDescriptor(appWithDescriptor(false)) {
		t.Fatal("image without app descriptor reported as bootable")
	}
	if hasAppDescriptor([]byte{0xE9, 1, 2}) {
		t.Fatal("truncated image reported as bootable")
	}
}

func TestFactoryBootable(t *testing.T) {
	img := make([]byte, defaultFactoryAppOffset+0x400)
	copy(img[defaultFactoryAppOffset:], appWithDescriptor(true))
	if !factoryBootable(img) {
		t.Fatal("factory image with app descriptor reported as not bootable")
	}
	copy(img[defaultFactoryAppOffset:], appWithDescriptor(false))
	if factoryBootable(img) {
		t.Fatal("factory image without app descriptor reported as bootable")
	}
}

// TestCachedReleaseImages checks real images when ESPCRYPT_IMAGE_DIR points at
// a directory of release images (skipped otherwise).
func TestCachedReleaseImages(t *testing.T) {
	dir := os.Getenv("ESPCRYPT_IMAGE_DIR")
	if dir == "" {
		t.Skip("ESPCRYPT_IMAGE_DIR not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.bin"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ok := hasAppDescriptor(b)
		if filepath.Base(f) != "" && len(b) > defaultFactoryAppOffset && !ok {
			ok = factoryBootable(b)
		}
		t.Logf("%-40s bootable=%v", filepath.Base(f), ok)
	}
}
