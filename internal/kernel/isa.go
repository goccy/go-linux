package kernel

import (
	"strings"

	"github.com/goccy/go-linux/internal/translate"
)

// The guest's optional instruction set features are the kernel's to
// choose: at boot it enables kwemu's (kw_set_isa) less those its
// command line's kw.isa= parameters turn off. kwemu then raises an
// illegal instruction for an instruction of a feature turned off, and
// BasicBlockJIT must not run one either: it takes the features
// guestISA says, read from the command line go-linux passes. The
// command line is text whose grammar the kernel defines (Linux's
// next_arg; the architecture's kw_isa_param), so it is parsed here as
// the kernel parses it; every input gives a set.

// isaNames are kw.isa='s names of the features and the bit of each (0:
// one that is always there or never translated, which the kernel
// ignores in kw.isa=, or that kwemu does not implement).
var isaNames = map[string]uint64{
	"aes": translate.ISAAES, "pmull": translate.ISAPMULL, "sha1": translate.ISASHA1, "sha2": translate.ISASHA2,
	"crc32": translate.ISACRC32, "atomics": translate.ISALSE, "lse": translate.ISALSE,
	"sha3": translate.ISASHA3, "sha512": translate.ISASHA512,
	// kwemu at this release implements neither.
	"jscvt": 0, "asimddp": 0, "dotprod": 0,
}

// guestISA is the set of features the kernel enables with command line
// cmdline.
func guestISA(cmdline string) uint64 {
	want := ^uint64(0)
	for _, arg := range kernelArgs(cmdline) {
		val, ok := strings.CutPrefix(arg, "kw.isa=")
		if !ok {
			continue
		}
		for _, tok := range strings.Split(val, ",") {
			if tok == "armv8" {
				want = 0
				continue
			}
			on := true
			if tok != "" && (tok[0] == '-' || tok[0] == '+') {
				on = tok[0] == '+'
				tok = tok[1:]
			}
			bit, known := isaNames[tok]
			switch {
			case !known: // ignored, as the kernel does (and "", "fp", "asimd", "cpuid")
			case on:
				want |= bit
			default:
				want &^= bit
			}
		}
	}
	isa := want & translate.ISAKwemu
	if isa&translate.ISASHA2 == 0 {
		isa &^= translate.ISASHA512 // kw_set_isa: SHA512 needs SHA2
	}
	return isa
}

// kernelArgs splits a command line into its parameters as Linux's
// next_arg does: at spaces outside double quotes, a parameter's quotes
// (around it, or around its value) dropped; "--" ends them.
func kernelArgs(cmdline string) []string {
	var args []string
	s := cmdline
	for {
		s = strings.TrimLeft(s, " \t\n\v\f\r")
		if s == "" {
			return args
		}
		quoted := s[0] == '"'
		if quoted {
			s = s[1:]
		}
		inQuote, equals, i := quoted, -1, 0
		for ; i < len(s); i++ {
			if strings.IndexByte(" \t\n\v\f\r", s[i]) >= 0 && !inQuote {
				break
			}
			if equals < 0 && s[i] == '=' {
				equals = i
			}
			if s[i] == '"' {
				inQuote = !inQuote
			}
		}
		arg := s[:i]
		s = s[i:]
		closing := i > 0 && arg[i-1] == '"'
		if equals >= 0 && equals+1 < len(arg) && arg[equals+1] == '"' {
			// The value's quotes.
			if closing {
				arg = arg[:len(arg)-1]
				closing = false
			}
			arg = arg[:equals+1] + arg[equals+2:]
		}
		if quoted && closing {
			arg = arg[:len(arg)-1]
		}
		if arg == "--" {
			return args
		}
		args = append(args, arg)
	}
}
