package translate

// The SHA extensions, of arm64's own: the two order the words of the state
// and of the message the other way around, and x86's SHA-256 instruction
// does two rounds where arm64's does four.

const (
	wSHA1C     = 0x5e000000
	wSHA1P     = 0x5e001000
	wSHA1M     = 0x5e002000
	wSHA256H   = 0x5e004000
	wSHA256H2  = 0x5e005000
	wSHA256SU0 = 0x5e282800
	wSHA256SU1 = 0x5e006000
)

// swapWords is d = b with its words the other way around.
func (l *gxLower) swapWords(d, b uint32) {
	l.v2(vREV64|sz(2), d, b)
	l.ext(d, d, d, 8)
}

// rotateWords is d = b's words rotated left by n; vT5 is lost, and d is not
// b.
func (l *gxLower) rotateWords(d, b, n uint32) {
	l.shlV(2, d, b, n)
	l.ushrV(2, vT5, b, 32-n)
	l.v3(vORR, d, d, vT5)
}

// sha1Rounds is SHA1RNDS4: four rounds of the state a (words D to A), of
// the message words b, E added to the first already.
func sha1Rounds(imm int64) laneFunc {
	k := imm & 3
	w := [4]uint32{wSHA1C, wSHA1P, wSHA1M, wSHA1P}[k]
	key := [4]uint64{0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6}[k]
	return func(l *gxLower, d, a, b uint32) {
		l.swapWords(vT0, a)
		l.swapWords(vT1, b)
		l.constV(vT2, key|key<<32, key|key<<32)
		l.v3(vADD|sz(2), vT1, vT1, vT2)
		l.zeroV(vT2)
		l.v3(w, vT0, vT2, vT1)
		l.swapWords(d, vT0)
	}
}

// sha1Next is SHA1NEXTE: b, its last word plus the rotated A of a.
func sha1Next(l *gxLower, d, a, b uint32) {
	l.rotateWords(vT0, a, 30)
	l.zeroV(vT1)
	l.insElem(2, vT1, 3, vT0, 3)
	l.v3(vADD|sz(2), d, b, vT1)
}

// sha1Schedule1 is SHA1MSG1.
func sha1Schedule1(l *gxLower, d, a, b uint32) {
	l.ext(vT0, b, a, 8)
	l.v3(vEOR, d, a, vT0)
}

// sha1Schedule2 is SHA1MSG2, whose last word (the lowest) is of its first.
func sha1Schedule2(l *gxLower, d, a, b uint32) {
	l.zeroV(vT1)
	l.ext(vT0, vT1, b, 12)
	l.v3(vEOR, vT0, vT0, a)
	l.rotateWords(vT2, vT0, 1)
	l.ext(vT0, vT2, vT1, 12)
	l.rotateWords(vT3, vT0, 1)
	l.v3(vEOR, d, vT2, vT3)
}

// sha256Rounds is SHA256RNDS2: a is the state's words H, G, D, C, b F, E, B,
// A, and XMM0 has the message words of two rounds. arm64's does four: the
// state after two is the older half of that after four.
func sha256Rounds(l *gxLower, d, a, b uint32) {
	l.v2(vREV64|sz(2), vT0, b)       // E, F, A, B
	l.v2(vREV64|sz(2), vT1, a)       // G, H, C, D
	l.v3(vZIP2|sz(3), vT2, vT0, vT1) // A, B, C, D
	l.v3(vZIP1|sz(3), vT3, vT0, vT1) // E, F, G, H
	vmov(l, vT4, vT2)                //
	l.v3(wSHA256H, vT2, vT3, 0)      //
	l.v3(wSHA256H2, vT3, vT4, 0)     //
	l.v3(vZIP2|sz(3), vT0, vT3, vT2) // the E, F, A, B of two rounds before
	l.v2(vREV64|sz(2), d, vT0)
}

// sha256Schedule1 is SHA256MSG1.
func sha256Schedule1(l *gxLower, d, a, b uint32) {
	vmov(l, vT0, a)
	l.v2(wSHA256SU0, vT0, b)
	vmov(l, d, vT0)
}

// sha256Schedule2 is SHA256MSG2: arm64's adds words 9 to 12 too, zeros here.
func sha256Schedule2(l *gxLower, d, a, b uint32) {
	l.zeroV(vT1)
	vmov(l, vT2, b)
	l.insElem(2, vT2, 0, vT1, 0)
	vmov(l, vT0, a)
	l.v3(wSHA256SU1, vT0, vT1, vT2)
	vmov(l, d, vT0)
}
