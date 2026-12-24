package rand

import (
	"github.com/xtaci/xlib-go/unsafe"
	"gitlab.com/go-extension/rand"
)

func String(n int) string {
	const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

	str := make([]byte, n)
	for i := 0; i < n; {
		// Each value has ten 6-bit indexes, the ones out of range are skipped.
		v := rand.Standard.Uint64()
		for j := 0; j < 10 && i < n; j++ {
			if k := v & 63; k < uint64(len(chars)) {
				str[i] = chars[k]
				i++
			}
			v >>= 6
		}
	}

	return unsafe.DataString(str)
}
