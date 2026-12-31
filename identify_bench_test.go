package libmagic

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/yizhibenpao/go-libmagic/internal/elfsample"
)

// One operation is a description and MIME lookup, as in the scanner.
// Set LIBMAGIC_PARITY_DB to benchmark the scanner's custom.mgc:magic.mgc.
func BenchmarkIdentify(b *testing.B) {
	path := os.Getenv("LIBMAGIC_PARITY_DB")
	if path == "" {
		path = filepath.Join("testdata", "magic.mgc")
	}
	if err := Open(path); err != nil {
		b.Fatal(err)
	}
	defer Close()
	dir := b.TempDir()
	block := bytes.Repeat([]byte{0xa5, 0, 0x29, 0xff}, 1024)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"Short", []byte("ok\n")},
		{"Binary4K", block},
		{"ASCII4K", bytes.Repeat([]byte("sample line 123\n"), 256)},
		{"ELF", elfsample.Cases()["64-le-shared"]},
		{"Over1M", bytes.Repeat(block, 257)},
	} {
		file := filepath.Join(dir, tc.name)
		if err := os.WriteFile(file, tc.data, 0600); err != nil {
			b.Fatal(err)
		}
		b.Run("File/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := GetFiletype(file); err != nil {
					b.Fatal(err)
				}
				if _, err := GetMimetype(file); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Buffer/"+tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := magicLib.Buffer(tc.data); err != nil {
					b.Fatal(err)
				}
				if _, err := mimeLib.BufferMIMEType(tc.data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
