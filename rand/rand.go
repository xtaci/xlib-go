package rand

import (
	"github.com/xtaci/xlib-go/unsafe"
	"gitlab.com/go-extension/rand"
)

func String(n int) string {
	chars := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

	str := make([]byte, n)
	for i := range n {
		str[i] = chars[rand.Standard.IntN(62)]
	}

	return unsafe.DataString(str)
}
