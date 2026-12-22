package secconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var errParams = errors.New(DetailInvalidParams)

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ApplyParams are the validated parameters of sec_config_apply.
type ApplyParams struct {
	Provider string
	File     string
	OS       string
	Revision string // the server's revision hash, echoed back as the effective hash once the file matches
	SHA256   string // of Body
	Body     string
	// Preserve is the directive to carry over from the file being replaced (`User` for clamd.conf, `DatabaseOwner` for freshclam.conf, Linux only);
	// "" when the job does not ask (an older server: the agent then keeps the privilege drop by itself).
	Preserve string
}

// HashParams are the validated parameters of sec_config_hash.
type HashParams struct {
	Provider string
	File     string
	OS       string
}

func decodeObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil || dec.More() || m == nil {
		return nil, errParams
	}
	return m, nil
}

func str(m map[string]json.RawMessage, k string) (string, bool) {
	v, ok := m[k]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", false
	}
	return s, true
}

func validFile(provider, file string) bool {
	return provider == ProviderClamAV && (file == FileClamd || file == FileFreshclam)
}

func validOS(s string) bool { return s == "linux" || s == "windows" }

func chunkKey(i int) string { return fmt.Sprintf("body_%02d", i) }

// ParseApplyParams validates sec_config_apply: {"provider":"clamav","file":"clamd.conf","os":"linux","revision":"<64 hex>","sha256":"<64 hex>","size":123,
// "body_01":"...","body_02":"..."}. The body is the concatenation of body_01.. (consecutive, every chunk but the last exactly ChunkBytes long).
func ParseApplyParams(raw json.RawMessage) (ApplyParams, error) {
	m, err := decodeObject(raw)
	if err != nil {
		return ApplyParams{}, err
	}
	var p ApplyParams
	var ok bool
	if p.Provider, ok = str(m, "provider"); !ok {
		return p, errParams
	}
	if p.File, ok = str(m, "file"); !ok || !validFile(p.Provider, p.File) {
		return p, errParams
	}
	if p.OS, ok = str(m, "os"); !ok || !validOS(p.OS) {
		return p, errParams
	}
	if p.Revision, ok = str(m, "revision"); !ok || !hexRe.MatchString(p.Revision) {
		return p, errParams
	}
	if p.SHA256, ok = str(m, "sha256"); !ok || !hexRe.MatchString(p.SHA256) {
		return p, errParams
	}
	var size int
	if v, has := m["size"]; !has || json.Unmarshal(v, &size) != nil || size < 1 || size > MaxBodyBytes {
		return p, errParams
	}
	var b strings.Builder
	n := 0
	for i := 1; i <= MaxChunks; i++ {
		c, has := str(m, chunkKey(i))
		if !has {
			break
		}
		n++
		if c == "" || len(c) > ChunkBytes {
			return p, errParams
		}
		b.WriteString(c)
		if len(c) < ChunkBytes {
			break
		}
	}
	// no stray key: the allowed set is exactly the fixed keys plus the n chunks read above
	if raw, has := m["preserve"]; has {
		var v string
		if json.Unmarshal(raw, &v) != nil || p.OS != "linux" || v == "" || v != preserveDirective[p.File] {
			return p, errParams
		}
		p.Preserve = v
	}
	want := 6 + n
	if p.Preserve != "" {
		want++
	}
	if len(m) != want || n == 0 || b.Len() != size {
		return p, errParams
	}
	for i := 1; i <= n; i++ {
		if _, has := m[chunkKey(i)]; !has {
			return p, errParams
		}
	}
	p.Body = b.String()
	return p, nil
}

// ParseHashParams validates sec_config_hash: {"provider":"clamav","file":"clamd.conf","os":"linux"}.
func ParseHashParams(raw json.RawMessage) (HashParams, error) {
	m, err := decodeObject(raw)
	if err != nil || len(m) != 3 {
		return HashParams{}, errParams
	}
	var p HashParams
	var ok bool
	if p.Provider, ok = str(m, "provider"); !ok {
		return p, errParams
	}
	if p.File, ok = str(m, "file"); !ok || !validFile(p.Provider, p.File) {
		return p, errParams
	}
	if p.OS, ok = str(m, "os"); !ok || !validOS(p.OS) {
		return p, errParams
	}
	return p, nil
}

// SumHex is the SHA-256 of b in lower-case hex.
func SumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
