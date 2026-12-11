// Command pyport writes the golden values the Python port (ableton-commit)
// checks its format code against: the chunker's gear table, chunk
// boundaries, tree hashes and version records, all from inputs both
// languages can make (no math/rand data).
//
//	go run ./tools/pyport > formats.json
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/nonlabhq/r3v/internal/als"
	"github.com/nonlabhq/r3v/internal/blob"
	"github.com/nonlabhq/r3v/internal/chunk"
	"github.com/nonlabhq/r3v/internal/manifest"
	"github.com/nonlabhq/r3v/internal/xmltree"
)

// stream is n bytes of SHA-256(seed || counter), counter big-endian.
func stream(seed string, n int) []byte {
	out := make([]byte, 0, n+32)
	var ctr [8]byte
	for i := uint64(0); len(out) < n; i++ {
		binary.BigEndian.PutUint64(ctr[:], i)
		s := sha256.Sum256(append([]byte(seed), ctr[:]...))
		out = append(out, s[:]...)
	}
	return out[:n]
}

type chunkCase struct {
	Data   string   `json:"data"` // "stream:<seed>" or "zeros"
	Size   int      `json:"size"`
	Sizes  []int    `json:"sizes"`
	Hashes []string `json:"hashes"`
}

type manifestCase struct {
	Name     string     `json:"name"`
	Manifest manifestIn `json:"manifest"`
	Encoded  string     `json:"encoded"`
	ID       string     `json:"id"`
}

// manifestIn mirrors the fields a Manifest is encoded from.
type manifestIn struct {
	Version   int                  `json:"version"`
	Parents   []string             `json:"parents"`
	Author    string               `json:"author"`
	AuthorID  string               `json:"author_id"`
	Time      string               `json:"time"`
	Message   string               `json:"message"`
	Branch    string               `json:"branch"`
	Actor     *manifest.Actor      `json:"actor"`
	FileCount int                  `json:"file_count"`
	TotalSize int64                `json:"total_size"`
	Tree      string               `json:"tree"`
	External  []manifest.FileEntry `json:"external"`
	Packs     []string             `json:"packs"`
	Missing   []string             `json:"missing"`
}

type treeCase struct {
	Files []manifest.FileEntry `json:"files"`
	Root  string               `json:"root"`
	Trees map[string]string    `json:"trees"`
}

func hashOf(s string) string { return manifest.ID([]byte(s)) }

func main() {
	r := rand.New(rand.NewSource(42))
	gear := make([]string, 256)
	for i := range gear {
		gear[i] = strconv.FormatUint(r.Uint64(), 10)
	}

	var chunks []chunkCase
	add := func(kind string, data []byte) {
		c := chunkCase{Data: kind, Size: len(data), Sizes: []int{}, Hashes: []string{}}
		chunk.Cut(bytes.NewReader(data), func(p []byte) error {
			c.Sizes = append(c.Sizes, len(p))
			c.Hashes = append(c.Hashes, chunk.HashOf(p))
			return nil
		})
		chunks = append(chunks, c)
	}
	add("stream:r3v", stream("r3v", 20<<20))
	add("zeros", make([]byte, 10<<20))
	for _, n := range []int{0, 1, chunk.Min, chunk.Min + 1, chunk.Max, chunk.Max + 1} {
		add("stream:edge", stream("edge", n))
	}

	tricky := "Add <rules> & \"notes\"\u2028\u2029 \x00\x01\x1f\x7f \t\r\n\b\f é 中文 🎛️ \\ /"
	cases := []manifestIn{
		{Version: 2, Parents: []string{}, Author: "yi", Time: "2026-01-01T00:00:00Z", Message: "m", Branch: "idea",
			Tree: hashOf("tree"), FileCount: 3, TotalSize: 42},
		{Version: 2, Parents: nil, Author: "", Time: "2026-01-01T00:00:00Z", Message: "", Tree: hashOf("t")},
		{Version: 2, Parents: []string{hashOf("a"), hashOf("b")}, Author: tricky, AuthorID: "m1", Time: "2026-10-10T08:00:00Z",
			Message: tricky, Branch: "Mia 的主歌", Actor: &manifest.Actor{Kind: "agent", Tool: "claude-code"},
			FileCount: 21, TotalSize: 51969, Tree: hashOf("tree"),
			External: []manifest.FileEntry{{Path: "C:/Samples/kick <1>.wav", Hash: hashOf("kick"), Size: 4}},
			Packs:    []string{"Core Library"}, Missing: []string{"/Users/x/gone & lost.aif"}},
		{Version: 1, Parents: []string{hashOf("p")}, Author: "Mia", Time: "2026-10-10T08:00:00Z", Message: "x",
			Actor: &manifest.Actor{}, Tree: hashOf("t"), External: []manifest.FileEntry{}, Packs: []string{}},
	}
	var manifests []manifestCase
	for i, in := range cases {
		m := &manifest.Manifest{Version: in.Version, Parents: in.Parents, Author: in.Author, AuthorID: in.AuthorID,
			Time: in.Time, Message: in.Message, Branch: in.Branch, Actor: in.Actor, FileCount: in.FileCount,
			TotalSize: in.TotalSize, Tree: in.Tree, External: in.External, Packs: in.Packs, Missing: in.Missing}
		data := m.Seal()
		manifests = append(manifests, manifestCase{Name: strconv.Itoa(i), Manifest: in, Encoded: string(data), ID: m.ID})
	}

	files := []manifest.FileEntry{
		{Path: "Song.als", Hash: hashOf("1"), Size: 1},
		{Path: "Samples/Recorded/take 1.wav", Hash: hashOf("2"), Size: 2},
		{Path: "Samples/Imported/kick é.wav", Hash: hashOf("3"), Size: 3},
		{Path: "Ableton Project Info/Project8_1.cfg", Hash: hashOf("4"), Size: 0},
		{Path: "a.b", Hash: hashOf("5"), Size: 5},
		{Path: "a/c", Hash: hashOf("6"), Size: 6},
		{Path: "Z", Hash: hashOf("7"), Size: 7},
		{Path: "中文/🎛️.adg", Hash: hashOf("8"), Size: 8},
	}
	root, trees, err := manifest.BuildTrees(files)
	if err != nil {
		panic(err)
	}
	tc := treeCase{Files: files, Root: root, Trees: map[string]string{}}
	for h, d := range trees {
		tc.Trees[h] = string(d)
	}

	// Blobs as Go stores them, for the decoders: plain contents, zstd,
	// stored behind the header, and a chunk list.
	level := []byte(strings.Repeat("<MidiNote Time=\"0\" Duration=\"0.25\" Velocity=\"100\" />\n", 400))
	trickyBlob := append([]byte(blob.Magic+"z"), stream("tricky", 100)...)
	list := (&chunk.List{Pieces: []chunk.Piece{{Hash: hashOf("a"), Size: 1}, {Hash: hashOf("b"), Size: 2}}}).Encode()
	blobs := []map[string]string{}
	for name, b := range map[string][]byte{"plain": []byte("plain contents"), "zstd": level, "stored": trickyBlob} {
		blobs = append(blobs, map[string]string{"name": name, "contents": base64.StdEncoding.EncodeToString(b),
			"blob": base64.StdEncoding.EncodeToString(blob.EncodeBytes(b))})
	}
	blobs = append(blobs, map[string]string{"name": "chunks", "contents": base64.StdEncoding.EncodeToString(list),
		"blob": base64.StdEncoding.EncodeToString(blob.ChunkList(list))})
	sort.Slice(blobs, func(i, j int) bool { return blobs[i]["name"] < blobs[j]["name"] })

	// Fingerprints of snippets: noise, sorted attributes, kept track ids,
	// trimmed text, FileRef locations, skipped tags.
	type fpCase struct {
		XML  string   `json:"xml"`
		Skip []string `json:"skip"`
		Hash string   `json:"hash"`
	}
	var fps []fpCase
	for _, c := range []fpCase{
		{XML: `<A b="2" a="1"><B>  text  </B><C /></A>`},
		{XML: `<MidiTrack Id="7" Z="1"><Name Value="x" /><LomId Value="5" /><D Id="9" SelectedToolPanel="3" /></MidiTrack>`},
		{XML: `<C><FileRef><Path Value="/a" /><RelativePath Value="b" /><OriginalCrc Value="7" /></FileRef></C>`},
		{XML: "<A>\u3000 é \t</A>"},
		{XML: `<A><Name Value="n" /><Notes><N /></Notes></A>`, Skip: []string{"Notes"}},
	} {
		root, err := xmltree.Parse([]byte(c.XML))
		if err != nil {
			panic(err)
		}
		c.Hash = als.Fingerprint(root, c.Skip...)
		if c.Skip == nil {
			c.Skip = []string{}
		}
		fps = append(fps, c)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	enc.Encode(map[string]any{
		"note":         "generated by upstream/r3v/tools/pyport; do not edit",
		"gear":         gear,
		"chunks":       chunks,
		"manifests":    manifests,
		"tree":         tc,
		"blobs":        blobs,
		"fingerprints": fps,
	})
}
