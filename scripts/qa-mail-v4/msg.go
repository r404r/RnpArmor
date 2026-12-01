//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
)

// These are test containers with standard MAPI property streams. The
// attachment layouts model MS-OXOSMIME and GpgOL separately. No Outlook
// version is asserted to produce these bytes.
type msgAttachment struct {
	media, name string
	data        []byte
}

type cfbEntry struct {
	name        string
	kind, color byte
	left, right uint32
	child       uint32
	start       uint32
	size        uint64
}

const (
	cfbFree = ^uint32(0)
	cfbEnd  = cfbFree - 1
	cfbFAT  = cfbFree - 2
	sector  = 512
	mini    = 64
)

var le = binary.LittleEndian

type compound struct {
	dir      []cfbEntry
	miniFAT  []uint32
	miniData []byte
}

type variableProp struct {
	tag  uint32
	data []byte
}

func stringProp(id uint32, text string) variableProp {
	return variableProp{id<<16 | 0x001f, unicodeLE(text)}
}

func unicodeLE(text string) []byte {
	var data []byte
	for _, word := range utf16.Encode([]rune(text)) {
		data = le.AppendUint16(data, word)
	}
	return data
}

func propEntry(tag uint32, sizeOrValue uint32) []byte {
	var result [16]byte
	le.PutUint32(result[0:4], tag)
	le.PutUint32(result[4:8], 0x06) // readable and writable
	le.PutUint32(result[8:12], sizeOrValue)
	return result[:]
}

func outlookFixture(subject, contentHeader, body string, attachments ...msgAttachment) ([]byte, error) {
	c := compound{}
	root := c.entry("Root Entry", 5, nil)
	nameMap := c.entry("__nameid_version1.0", 1, nil)
	c.siblings(nameMap, []uint32{
		c.entry("__substg1.0_00020102", 2, nil),
		c.entry("__substg1.0_00030102", 2, nil),
		c.entry("__substg1.0_00040102", 2, nil),
	})
	class := "IPM.Note"
	if len(attachments) == 1 && attachments[0].media == "multipart/signed" {
		class = "IPM.Note.SMIME.MultipartSigned"
	}
	messageProps := make([]byte, 32)
	le.PutUint32(messageProps[12:16], uint32(len(attachments))) // next attachment ID
	le.PutUint32(messageProps[20:24], uint32(len(attachments)))
	messageProps = append(messageProps, propEntry(0x340d0003, 0x00040000)...) // STORE_UNICODE_OK
	messageProps = append(messageProps, propEntry(0x0e070003, 0x00000010)...) // MSGFLAG_HASATTACH
	rootStreams := c.propertyStreams(messageProps,
		stringProp(0x001a, class),
		stringProp(0x0037, subject),
		stringProp(0x007d, mailHeaders(subject)+contentHeader+crlf+crlf),
		stringProp(0x0c1a, "QA Sender"),
		stringProp(0x0c1f, "sender@example.invalid"),
		stringProp(0x0e04, "QA Recipient"),
		stringProp(0x1000, body),
	)
	rootStreams = append(rootStreams, nameMap)
	for i, attachment := range attachments {
		oid := c.entry(fmt.Sprintf("__attach_version1.0_#%08X", i), 1, nil)
		props := make([]byte, 8)
		props = append(props, propEntry(0x0e210003, uint32(i))...) // PidTagAttachNumber
		props = append(props, propEntry(0x37050003, 1)...)         // ATTACH_BY_VALUE
		children := c.propertyStreams(props,
			variableProp{0x37010102, attachment.data},
			stringProp(0x3704, attachment.name),
			stringProp(0x3707, attachment.name),
			stringProp(0x370e, attachment.media),
		)
		c.siblings(oid, children)
		rootStreams = append(rootStreams, oid)
	}
	c.siblings(root, rootStreams)
	return c.build()
}

func (c *compound) propertyStreams(properties []byte, values ...variableProp) []uint32 {
	children := make([]uint32, 0, len(values)+1)
	for _, property := range values {
		size := uint32(len(property.data))
		if property.tag&0xffff == 0x001f {
			size += 2 // MSG PtypString size includes the implicit Unicode terminator.
		}
		properties = append(properties, propEntry(property.tag, size)...)
		children = append(children, c.entry(fmt.Sprintf("__substg1.0_%08X", property.tag), 2, property.data))
	}
	return append(children, c.entry("__properties_version1.0", 2, properties))
}

func (c *compound) entry(name string, kind byte, data []byte) uint32 {
	id := uint32(len(c.dir))
	item := cfbEntry{name: name, kind: kind, color: 1, left: cfbFree, right: cfbFree, child: cfbFree}
	if kind == 2 {
		item.start = cfbEnd
		item.size = uint64(len(data))
	}
	if len(data) > 0 {
		item.start = uint32(len(c.miniFAT))
		count := sectors(len(data), mini)
		c.miniFAT = appendChain(c.miniFAT, count)
		c.miniData = append(c.miniData, data...)
		c.miniData = append(c.miniData, make([]byte, count*mini-len(data))...)
	}
	c.dir = append(c.dir, item)
	return id
}

func (c *compound) siblings(parent uint32, ids []uint32) {
	slices.SortFunc(ids, func(a, b uint32) int {
		first, second := c.dir[a].name, c.dir[b].name
		if len(first) != len(second) {
			return len(first) - len(second)
		}
		return strings.Compare(strings.ToUpper(first), strings.ToUpper(second))
	})
	deepest := 0
	for n := len(ids); n > 1; n /= 2 {
		deepest++
	}
	var tree func([]uint32, int) uint32
	tree = func(items []uint32, depth int) uint32 {
		if len(items) == 0 {
			return cfbFree
		}
		mid := len(items) / 2
		id := items[mid]
		c.dir[id].left = tree(items[:mid], depth+1)
		c.dir[id].right = tree(items[mid+1:], depth+1)
		// In the median tree all leaves are on one of two adjacent
		// levels. Red at the deepest level equalizes black heights.
		if depth == deepest && depth > 0 {
			c.dir[id].color = 0
		}
		return id
	}
	c.dir[parent].child = tree(ids, 0)
}

func (c *compound) build() ([]byte, error) {
	const entriesPerSector = sector / 4
	var fat []uint32
	var body bytes.Buffer
	add := func(data []byte) uint32 {
		start := uint32(len(fat))
		count := sectors(len(data), sector)
		fat = appendChain(fat, count)
		body.Write(data)
		body.Write(make([]byte, count*sector-len(data)))
		return start
	}
	for _, item := range c.dir {
		if item.kind == 2 && item.size >= 4096 {
			return nil, errors.New("fixture CFB supports only mini-stream properties")
		}
		if len(unicodeLE(item.name)) >= 64 {
			return nil, fmt.Errorf("CFB name too long: %s", item.name)
		}
	}
	minStart := add(c.miniData)
	c.dir[0].start, c.dir[0].size = minStart, uint64(len(c.miniData))
	minFATCount := sectors(len(c.miniFAT)*4, sector)
	minFATStart := add(fatBytes(c.miniFAT, minFATCount*entriesPerSector))

	var directory bytes.Buffer
	for _, item := range c.dir {
		directory.Write(dirBytes(item))
	}
	for directory.Len()%sector != 0 {
		directory.Write(dirBytes(cfbEntry{left: cfbFree, right: cfbFree, child: cfbFree}))
	}
	dirStart := add(directory.Bytes())
	fatIndex := uint32(len(fat))
	fat = append(fat, cfbFAT)
	if len(fat) > entriesPerSector {
		return nil, errors.New("fixture CFB exceeds its single FAT sector")
	}
	body.Write(fatBytes(fat, entriesPerSector))

	header := make([]byte, sector)
	copy(header, []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1})
	le.PutUint16(header[24:26], 0x003e)
	le.PutUint16(header[26:28], 3)
	le.PutUint16(header[28:30], 0xfffe)
	le.PutUint16(header[30:32], 9)
	le.PutUint16(header[32:34], 6)
	le.PutUint32(header[44:48], 1) // FAT sector count
	le.PutUint32(header[48:52], dirStart)
	le.PutUint32(header[56:60], 4096)
	le.PutUint32(header[60:64], minFATStart)
	le.PutUint32(header[64:68], uint32(minFATCount))
	le.PutUint32(header[68:72], cfbEnd) // no additional DIFAT sectors
	copy(header[76:], fatBytes([]uint32{fatIndex}, 109))
	return append(header, body.Bytes()...), nil
}

func dirBytes(item cfbEntry) []byte {
	var entry [128]byte
	if item.kind != 0 {
		name := append(unicodeLE(item.name), 0, 0)
		copy(entry[0:64], name)
		le.PutUint16(entry[64:66], uint16(len(name)))
	}
	entry[66], entry[67] = item.kind, item.color
	le.PutUint32(entry[68:72], item.left)
	le.PutUint32(entry[72:76], item.right)
	le.PutUint32(entry[76:80], item.child)
	le.PutUint32(entry[116:120], item.start)
	le.PutUint64(entry[120:128], item.size)
	return entry[:]
}

func sectors(length, size int) int {
	return (length + size - 1) / size
}

func appendChain(fat []uint32, count int) []uint32 {
	for i := 1; i < count; i++ {
		fat = append(fat, uint32(len(fat)+1))
	}
	if count > 0 {
		fat = append(fat, cfbEnd)
	}
	return fat
}

func fatBytes(fat []uint32, entries int) []byte {
	data := make([]byte, 0, entries*4)
	for _, entry := range fat {
		data = le.AppendUint32(data, entry)
	}
	for len(data) < entries*4 {
		data = le.AppendUint32(data, cfbFree)
	}
	return data
}
