package kernel

import (
	"slices"
	"testing"

	"github.com/goccy/go-linux/internal/translate"
)

func TestKernelArgs(t *testing.T) {
	for _, c := range []struct {
		cmdline string
		want    []string
	}{
		{"", nil},
		{"  a=1  b ", []string{"a=1", "b"}},
		{`a="x y" b`, []string{"a=x y", "b"}},
		{`"a=x y" b`, []string{"a=x y", "b"}},
		{`"a="x y"" b`, []string{"a=x", `y""`, "b"}}, // the quote after = closes the first
		{"a -- b", []string{"a"}},
		{"a --=1 b", []string{"a", "--=1", "b"}},
	} {
		if got := kernelArgs(c.cmdline); !slices.Equal(got, c.want) {
			t.Errorf("kernelArgs(%q) = %q, want %q", c.cmdline, got, c.want)
		}
	}
}

func TestGuestISA(t *testing.T) {
	const all = translate.ISAKwemu
	for _, c := range []struct {
		cmdline string
		want    uint64
	}{
		{"console=hvc0", all},
		{"kw.isa=armv8", 0},
		{"kw.isa=armv8,+crc32", translate.ISACRC32},
		{"kw.isa=-lse", all &^ translate.ISALSE},
		{"kw.isa=-atomics,pmull", all &^ translate.ISALSE},
		{"kw.isa=-sha2", all &^ (translate.ISASHA2 | translate.ISASHA512)},
		{"kw.isa=armv8,sha512", 0},
		{"kw.isa=armv8 kw.isa=sha2,sha512", translate.ISASHA2 | translate.ISASHA512},
		{"kw.isa=armv8,bogus,,fp,cpuid,jscvt,+dotprod", 0},
		{`kw.isa="-aes,-sha3"`, all &^ (translate.ISAAES | translate.ISASHA3)},
		{"-- kw.isa=armv8", all},
	} {
		if got := guestISA(c.cmdline); got != c.want {
			t.Errorf("guestISA(%q) = %#x, want %#x", c.cmdline, got, c.want)
		}
	}
}
