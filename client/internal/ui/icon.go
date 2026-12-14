//go:build windows

package ui

import (
	"encoding/binary"
)

// AppIconBytes generates a valid 32x32 32-bit ARGB Windows .ico image in memory (LanDrive blue shield/drive icon).
func AppIconBytes() []byte {
	const w, h = 32, 32
	const pixelBytes = w * h * 4
	const maskRowBytes = ((w + 31) / 32) * 4
	const maskBytes = maskRowBytes * h
	const dibSize = 40 + pixelBytes + maskBytes

	buf := make([]byte, 6+16+dibSize)

	// ICONDIR
	binary.LittleEndian.PutUint16(buf[0:2], 0)
	binary.LittleEndian.PutUint16(buf[2:4], 1) // 1 = ICO
	binary.LittleEndian.PutUint16(buf[4:6], 1) // 1 image

	// ICONDIRENTRY
	buf[6] = w
	buf[7] = h
	buf[8] = 0
	buf[9] = 0
	binary.LittleEndian.PutUint16(buf[10:12], 1)
	binary.LittleEndian.PutUint16(buf[12:14], 32)
	binary.LittleEndian.PutUint32(buf[14:18], uint32(dibSize))
	binary.LittleEndian.PutUint32(buf[18:22], 22)

	// BITMAPINFOHEADER (height is doubled for XOR+AND masks in ICO)
	hdr := buf[22:62]
	binary.LittleEndian.PutUint32(hdr[0:4], 40)
	binary.LittleEndian.PutUint32(hdr[4:8], w)
	binary.LittleEndian.PutUint32(hdr[8:12], h*2)
	binary.LittleEndian.PutUint16(hdr[12:14], 1)
	binary.LittleEndian.PutUint16(hdr[14:16], 32)
	binary.LittleEndian.PutUint32(hdr[20:24], pixelBytes+maskBytes)

	pix := buf[62 : 62+pixelBytes]
	// Bottom-up BGRA rows
	for y := 0; y < h; y++ {
		invY := h - 1 - y
		for x := 0; x < w; x++ {
			off := (y*w + x) * 4
			if x >= 2 && x < 30 && invY >= 4 && invY < 28 {
				// Rounded blue network drive body (#2563EB)
				b, g, r, a := byte(0xEB), byte(0x63), byte(0x25), byte(0xFF)
				// Bottom drive bay accent bar (#0F172A) + green LED (#10B981)
				if invY >= 20 && invY <= 25 && x >= 5 && x <= 26 {
					b, g, r = 0x2A, 0x17, 0x0F
					if x >= 21 && x <= 24 && invY >= 21 && invY <= 24 {
						b, g, r = 0x81, 0xB9, 0x10
					}
				} else if invY >= 9 && invY <= 15 && x >= 11 && x <= 20 {
					// White cloud/lock emblem in center
					b, g, r = 0xFF, 0xF8, 0xF1
				}
				pix[off+0] = b
				pix[off+1] = g
				pix[off+2] = r
				pix[off+3] = a
			}
		}
	}
	return buf
}
