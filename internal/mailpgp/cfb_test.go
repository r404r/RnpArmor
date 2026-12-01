package mailpgp

import (
	"bytes"
	"encoding/binary"
	"unicode/utf16"
)

const (
	cfbFree uint32 = 0xFFFFFFFF
	cfbEnd  uint32 = 0xFFFFFFFE
	cfbFat  uint32 = 0xFFFFFFFD
	cfbSec         = 512
)

type cfbEnt struct {
	name               string
	typ                byte
	data               []byte
	child, left, right int
}

type cfbTree struct {
	ents []cfbEnt
}

func newCFB() *cfbTree {
	return &cfbTree{ents: []cfbEnt{{
		name: "Root Entry", typ: 5, child: -1, left: -1, right: -1,
	}}}
}

func (t *cfbTree) add(parent int, name string, typ byte, data []byte) int {
	id := len(t.ents)
	t.ents = append(t.ents, cfbEnt{name: name, typ: typ, data: data, child: -1, left: -1, right: -1})
	if t.ents[parent].child < 0 {
		t.ents[parent].child = id
		return id
	}
	c := t.ents[parent].child
	for t.ents[c].right >= 0 {
		c = t.ents[c].right
	}
	t.ents[c].right = id
	return id
}

func encodeCFB(ents []cfbEnt) ([]byte, error) {
	type placed struct {
		mini      bool
		start     uint32
		miniStart uint32
		sectors   int
	}
	place := make([]placed, len(ents))
	miniAt := uint32(0)
	var miniBlob []byte
	for i := range ents {
		if ents[i].typ != 2 {
			continue
		}
		n := len(ents[i].data)
		if n == 0 {
			place[i].start = cfbEnd
			continue
		}
		if n < 4096 {
			place[i].mini = true
			place[i].miniStart = miniAt
			count := (n + 63) / 64
			chunk := make([]byte, count*64)
			copy(chunk, ents[i].data)
			miniBlob = append(miniBlob, chunk...)
			miniAt += uint32(count)
			continue
		}
		place[i].sectors = (n + cfbSec - 1) / cfbSec
	}
	dirSectors := (len(ents) + 3) / 4
	if dirSectors < 1 {
		dirSectors = 1
	}
	miniStreamSectors := 0
	if len(miniBlob) > 0 {
		miniStreamSectors = (len(miniBlob) + cfbSec - 1) / cfbSec
	}
	miniFATSectors := 0
	if miniAt > 0 {
		miniFATSectors = 1
	}
	next := uint32(1)
	miniFATSec := cfbEnd
	if miniFATSectors > 0 {
		miniFATSec = next
		next++
	}
	dirStart := next
	next += uint32(dirSectors)
	miniStreamStart := cfbEnd
	if miniStreamSectors > 0 {
		miniStreamStart = next
		next += uint32(miniStreamSectors)
	}
	for i := range ents {
		if ents[i].typ == 2 && !place[i].mini && place[i].sectors > 0 {
			place[i].start = next
			next += uint32(place[i].sectors)
		} else if ents[i].typ == 2 && !place[i].mini {
			place[i].start = cfbEnd
		}
	}
	if next > 128 {
		return nil, fail(ErrTooLarge, "synthetic MSG is too large for the test writer")
	}
	fat := make([]uint32, 128)
	for i := range fat {
		fat[i] = cfbFree
	}
	fat[0] = cfbFat
	if miniFATSectors > 0 {
		fat[miniFATSec] = cfbEnd
	}
	chain := func(start uint32, n int) {
		for i := 0; i < n; i++ {
			if i+1 < n {
				fat[start+uint32(i)] = start + uint32(i) + 1
			} else {
				fat[start+uint32(i)] = cfbEnd
			}
		}
	}
	chain(dirStart, dirSectors)
	if miniStreamSectors > 0 {
		chain(miniStreamStart, miniStreamSectors)
	}
	for i := range ents {
		if ents[i].typ == 2 && !place[i].mini && place[i].sectors > 0 {
			chain(place[i].start, place[i].sectors)
		}
	}
	mfat := make([]uint32, 128)
	for i := range mfat {
		mfat[i] = cfbFree
	}
	cursor := uint32(0)
	for i := range ents {
		if !place[i].mini || len(ents[i].data) == 0 {
			continue
		}
		count := (len(ents[i].data) + 63) / 64
		for k := 0; k < count; k++ {
			if k+1 < count {
				mfat[cursor] = cursor + 1
			} else {
				mfat[cursor] = cfbEnd
			}
			cursor++
		}
	}

	total := int(next) + 1 // header + sectors
	buf := make([]byte, total*cfbSec)
	binary.LittleEndian.PutUint64(buf[0:8], 0xE11AB1A1E011CFD0)
	binary.LittleEndian.PutUint16(buf[24:26], 0x003E)
	binary.LittleEndian.PutUint16(buf[26:28], 3)
	binary.LittleEndian.PutUint16(buf[28:30], 0xFFFE)
	binary.LittleEndian.PutUint16(buf[30:32], 9)
	binary.LittleEndian.PutUint16(buf[32:34], 6)
	binary.LittleEndian.PutUint32(buf[44:48], 1)
	binary.LittleEndian.PutUint32(buf[48:52], dirStart)
	binary.LittleEndian.PutUint32(buf[56:60], 4096)
	if miniFATSectors > 0 {
		binary.LittleEndian.PutUint32(buf[60:64], miniFATSec)
		binary.LittleEndian.PutUint32(buf[64:68], uint32(miniFATSectors))
	} else {
		binary.LittleEndian.PutUint32(buf[60:64], cfbEnd)
	}
	binary.LittleEndian.PutUint32(buf[68:72], cfbEnd)
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:], cfbFree)
	}
	binary.LittleEndian.PutUint32(buf[76:], 0)

	putFAT := func(sec uint32, vals []uint32) {
		off := int(sec+1) * cfbSec
		for i, v := range vals {
			binary.LittleEndian.PutUint32(buf[off+i*4:], v)
		}
	}
	putFAT(0, fat)
	if miniFATSectors > 0 {
		putFAT(miniFATSec, mfat)
	}
	if len(miniBlob) > 0 {
		copy(buf[int(miniStreamStart+1)*cfbSec:], miniBlob)
	}
	for i := range ents {
		if ents[i].typ == 2 && !place[i].mini && len(ents[i].data) > 0 {
			copy(buf[int(place[i].start+1)*cfbSec:], ents[i].data)
		}
	}
	for i := range ents {
		off := int(dirStart+1)*cfbSec + i*128
		start := place[i].start
		if place[i].mini {
			start = place[i].miniStart
		}
		writeDir(buf[off:off+128], ents[i], start, miniStreamStart, len(miniBlob))
	}
	return buf, nil
}

func writeDir(dst []byte, ent cfbEnt, start, miniStreamStart uint32, miniLen int) {
	u := utf16.Encode([]rune(ent.name))
	if len(u) > 31 {
		u = u[:31]
	}
	for i, c := range u {
		binary.LittleEndian.PutUint16(dst[i*2:], c)
	}
	binary.LittleEndian.PutUint16(dst[64:66], uint16((len(u)+1)*2))
	dst[66] = ent.typ
	dst[67] = 1
	putID := func(at int, id int) {
		if id < 0 {
			binary.LittleEndian.PutUint32(dst[at:], cfbFree)
			return
		}
		binary.LittleEndian.PutUint32(dst[at:], uint32(id))
	}
	putID(68, ent.left)
	putID(72, ent.right)
	putID(76, ent.child)
	sector := start
	var size uint32
	switch ent.typ {
	case 5:
		sector = miniStreamStart
		size = uint32(miniLen)
		if miniLen == 0 {
			sector = cfbEnd
		}
	case 2:
		size = uint32(len(ent.data))
		if len(ent.data) == 0 {
			sector = cfbEnd
		}
	default:
		sector = cfbEnd
	}
	binary.LittleEndian.PutUint32(dst[116:120], sector)
	binary.LittleEndian.PutUint32(dst[120:124], size)
}

func utf16Prop(s string) []byte {
	u := utf16.Encode([]rune(s + "\x00"))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func u32prop(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func msgSigned(eml []byte, subject string) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop(subject))
	st := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(st, "__substg1.0_37010102", 2, eml)
	t.add(st, "__substg1.0_3707001F", 2, utf16Prop("message.eml"))
	t.add(st, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgGpgOL(skeleton, cipher []byte) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_0037001F", 2, utf16Prop("gpgol"))
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop("display body must not be verified"))
	a0 := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(a0, "__substg1.0_37010102", 2, skeleton)
	t.add(a0, "__substg1.0_3707001F", 2, utf16Prop("GpgOL_MIME_structure.mime"))
	t.add(a0, "__substg1.0_37050003", 2, u32prop(1))
	a1 := t.add(0, "__attach_version1.0_#00000001", 1, nil)
	t.add(a1, "__substg1.0_37010102", 2, cipher)
	t.add(a1, "__substg1.0_3707001F", 2, utf16Prop("GpgOL_original_OpenPGP_message.txt"))
	t.add(a1, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgLossy(body string, sig []byte) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop(body))
	a := t.add(0, "__attach_version1.0_#00000000", 1, nil)
	t.add(a, "__substg1.0_37010102", 2, sig)
	t.add(a, "__substg1.0_3707001F", 2, utf16Prop("signature.asc"))
	t.add(a, "__substg1.0_37050003", 2, u32prop(1))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

func msgPlain(body string) []byte {
	t := newCFB()
	t.add(0, "__substg1.0_1000001F", 2, utf16Prop(body))
	b, err := encodeCFB(t.ents)
	if err != nil {
		panic(err)
	}
	return b
}

// keep bytes import used by tests that compare streams
var _ = bytes.Equal
