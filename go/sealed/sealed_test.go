package sealed

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func newStream(t *testing.T, frame int) (*Stream, []byte, [SaltBytes]byte) {
	t.Helper()
	key, salt, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(key, salt, []byte("bound"), frame)
	if err != nil {
		t.Fatal(err)
	}
	return s, key, salt
}

// serial seals plain one frame at a time, as the format defines it.
func serial(key []byte, salt [SaltBytes]byte, bound, plain []byte, frame int) []byte {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	var out []byte
	for count := uint64(0); ; count++ {
		n := min(frame, len(plain))
		last := n < frame
		nonce := binary.BigEndian.AppendUint64(append([]byte(nil), salt[:]...), count)
		aad := binary.BigEndian.AppendUint64(append([]byte(nil), bound...), count)
		if last {
			aad = append(aad, 1)
		} else {
			aad = append(aad, 0)
		}
		c := aead.Seal(nil, nonce, plain[:n], aad)
		out = binary.BigEndian.AppendUint32(out, uint32(len(c)))
		out = append(out, c...)
		plain = plain[n:]
		if last {
			return out
		}
	}
}

func readAll(s *Stream, b []byte) ([]byte, error) {
	r := s.Reader(bytes.NewReader(b))
	defer r.Close()
	return io.ReadAll(r)
}

func TestSealedMatchesSerialAndOpens(t *testing.T) {
	for _, frame := range []int{chunkSize, 4 << 20} {
		for _, n := range []int{0, 1, frame - 1, frame, frame + 1, 3 * frame} {
			s, key, salt := newStream(t, frame)
			plain := make([]byte, n)
			rand.Read(plain)
			var out bytes.Buffer
			w := s.Writer(context.Background(), &out)
			if _, err := w.Write(plain); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), serial(key, salt, []byte("bound"), plain, frame)) {
				t.Fatalf("frame %d, %d bytes: parallel output differs from serial", frame, n)
			}
			got, err := readAll(s, out.Bytes())
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("frame %d, %d bytes: %v", frame, n, err)
			}
			sealed := out.Bytes()
			whole := 4 + frame + 16
			cases := map[string][]byte{
				"truncated": sealed[:len(sealed)-1],
				"trailing":  append(append([]byte(nil), sealed...), 0, 0, 0, 0, 0),
			}
			if n >= 2*frame {
				swapped := append([]byte(nil), sealed...)
				copy(swapped[:whole], sealed[whole:2*whole])
				copy(swapped[whole:2*whole], sealed[:whole])
				cases["reordered"] = swapped
				cases["last dropped"] = sealed[:3*whole]
			}
			for name, damaged := range cases {
				if _, err := readAll(s, damaged); !errors.Is(err, ErrDamaged) {
					t.Fatalf("frame %d, %d bytes %s: %v", frame, n, name, err)
				}
			}
		}
	}
}

func TestSealedOtherKeyFails(t *testing.T) {
	s, _, _ := newStream(t, chunkSize)
	var out bytes.Buffer
	if err := s.Seal(context.Background(), bytes.NewReader([]byte("chat")), &out); err != nil {
		t.Fatal(err)
	}
	other, _, _ := newStream(t, chunkSize)
	if _, err := readAll(other, out.Bytes()); !errors.Is(err, ErrDamaged) {
		t.Fatal(err)
	}
}

func TestSealedFrameAt(t *testing.T) {
	s, _, _ := newStream(t, 1000)
	plain := make([]byte, 3500)
	rand.Read(plain)
	var out bytes.Buffer
	if err := s.Seal(context.Background(), bytes.NewReader(plain), &out); err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(out.Bytes())
	for k := range int64(4) {
		got, err := s.FrameAt(r, k, nil)
		if err != nil || !bytes.Equal(got, plain[k*1000:min(k*1000+1000, 3500)]) {
			t.Fatalf("frame %d: %v", k, err)
		}
	}
	if _, err := s.FrameAt(r, 4, nil); !errors.Is(err, ErrDamaged) {
		t.Fatalf("past the end: %v", err)
	}
}
