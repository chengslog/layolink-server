package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"howett.net/plist"
)

var (
	appVersion        = regexp.MustCompile(`^[0-9]{1,8}(\.[0-9]{1,8}){0,2}$`)
	bundleID          = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	appInfoPath       = regexp.MustCompile(`^Payload/[^/]+\.app/Info\.plist$`)
	extensionInfoPath = regexp.MustCompile(`^Payload/[^/]+\.app/PlugIns/[^/]+\.appex/Info\.plist$`)
)

func validIPA(ok bool) { check(ok, 422, "invalid_ipa") }

func readPlist(data []byte) map[string]any {
	validIPA(len(data) > 0 && len(data) <= 1<<20)
	if bytes.HasPrefix(data, []byte("bplist")) {
		validIPA(len(data) >= 40 && binary.BigEndian.Uint64(data[len(data)-24:]) <= 65536)
	}
	var info map[string]any
	format, err := plist.Unmarshal(data, &info)
	validIPA(err == nil && info != nil && (format == plist.BinaryFormat || format == plist.XMLFormat))
	return info
}

// Inspect the arm64 executable without unpacking the archive. Read the XML
// entitlement slot of the embedded signature, never the provisioning profile.
func appEntitlements(f *zip.File) []string {
	validIPA(f != nil)
	r, err := f.Open()
	validIPA(err == nil)
	defer r.Close()
	read := func(n int) []byte { b := make([]byte, n); _, err := io.ReadFull(r, b); validIPA(err == nil); return b }
	le, be := binary.LittleEndian.Uint32, binary.BigEndian.Uint32
	header := read(32)
	validIPA(le(header) == 0xfeedfacf && le(header[4:]) == 0x100000c && le(header[12:]) == 2)
	count, size := int(le(header[16:])), int(le(header[20:]))
	validIPA(count > 0 && size <= 1<<20)
	commands := read(size)
	var offset, length int
	segment := false
	for range count {
		validIPA(len(commands) >= 8)
		n := int(le(commands[4:]))
		validIPA(n >= 8 && n <= len(commands))
		switch le(commands) {
		case 0x19:
			segment = segment || n >= 72
		case 0x2c:
			validIPA(n >= 24 && le(commands[16:]) == 0)
		case 0x1d:
			validIPA(n == 16)
			offset, length = int(le(commands[8:])), int(le(commands[12:]))
		}
		commands = commands[n:]
	}
	validIPA(segment && len(commands) == 0)
	if offset == 0 && length == 0 {
		return nil
	}
	skip := int64(offset - 32 - size)
	validIPA(skip >= 0 && length >= 12 && length <= 4<<20 && uint64(offset+length) <= f.UncompressedSize64)
	_, err = io.CopyN(io.Discard, r, skip)
	validIPA(err == nil)
	sig := read(length)
	validIPA(be(sig) == 0xfade0cc0)
	slots := int(be(sig[8:]))
	validIPA(slots <= (len(sig)-12)/8)
	var keys []string
	var der, xml bool
	for i := range slots {
		entry := sig[12+8*i:]
		if be(entry) == 7 {
			der = true
		}
		if be(entry) != 5 {
			continue
		}
		start := int(be(entry[4:]))
		validIPA(start <= len(sig)-8 && be(sig[start:]) == 0xfade7171)
		end := start + int(be(sig[start+4:]))
		validIPA(end > start+8 && end <= len(sig))
		xml = true
		for k := range readPlist(sig[start+8 : end]) {
			if !in(k, "application-identifier", "com.apple.developer.team-identifier") {
				keys = append(keys, k)
			}
		}
	}
	validIPA(!der || xml)
	return keys
}

func inspectIPA(filename string) (appID string, v appRelease) {
	archive, err := zip.OpenReader(filename)
	if archive != nil {
		defer archive.Close()
	}
	validIPA(err == nil && len(archive.File) <= 20000)
	files := map[string]*zip.File{}
	var infos []string
	var total uint64
	for _, f := range archive.File {
		name := strings.TrimSuffix(f.Name, "/")
		validIPA(name != "" && path.Clean(name) == name && !strings.HasPrefix(name, "/") && name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\:\x00") && files[name] == nil && (f.Mode().IsRegular() || f.Mode().IsDir()))
		files[name] = f
		validIPA(f.UncompressedSize64 <= 1<<30)
		total += f.UncompressedSize64
		validIPA(total <= 1<<30)
		if appInfoPath.MatchString(name) || extensionInfoPath.MatchString(name) {
			infos = append(infos, name)
		}
		// Check CRC and actual decompressed length even for non-metadata entries.
		r, e := f.Open()
		validIPA(e == nil)
		n, e := io.Copy(io.Discard, io.LimitReader(r, int64(f.UncompressedSize64)+1))
		r.Close()
		validIPA(e == nil && n == int64(f.UncompressedSize64))
	}
	validIPA(len(infos) > 0 && len(infos) <= 16)
	v.Privacy = map[string]string{}
	for _, name := range infos {
		r, e := files[name].Open()
		validIPA(e == nil)
		data, e := io.ReadAll(io.LimitReader(r, (1<<20)+1))
		r.Close()
		validIPA(e == nil)
		info := readPlist(data)
		value := func(k string) string { s, _ := info[k].(string); return s }
		exe := value("CFBundleExecutable")
		validIPA(exe != "" && path.Base(exe) == exe && exe != ".." && exe != ".")
		v.Entitlements = append(v.Entitlements, appEntitlements(files[path.Dir(name)+"/"+exe])...)
		for k := range info {
			if strings.HasSuffix(k, "UsageDescription") && value(k) != "" {
				v.Privacy[k] = value(k)
			}
		}
		if appInfoPath.MatchString(name) {
			validIPA(appID == "" && value("CFBundlePackageType") == "APPL")
			appID = value("CFBundleIdentifier")
			v.Version = value("CFBundleShortVersionString")
			v.Build = value("CFBundleVersion")
			v.MinOS = value("MinimumOSVersion")
			build, e := strconv.ParseUint(v.Build, 10, 32)
			validIPA(len(appID) <= 255 && bundleID.MatchString(appID) && appVersion.MatchString(v.Version) && (v.MinOS == "" || appVersion.MatchString(v.MinOS)) && e == nil && build > 0 && strconv.FormatUint(build, 10) == v.Build)
		}
	}
	validIPA(appID != "")
	slices.Sort(v.Entitlements)
	v.Entitlements = slices.Compact(v.Entitlements)
	return
}
