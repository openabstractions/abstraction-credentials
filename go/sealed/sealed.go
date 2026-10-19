// Package sealed seals a byte stream in AES-256-GCM frames and opens it in
// order. The data key is the caller's: it wraps the key with wrap@1 and
// stores the wrapped key beside the stream.
//
// A sealed stream is a run of frames. Each frame is a 4-byte big-endian
// ciphertext length and the ciphertext of at most the stream's frame size of
// plaintext. Every frame but the last holds a full frame; the last holds the
// rest, possibly none. A frame's nonce is the stream's 4-byte salt and the
// frame's 8-byte counter, and its associated data is the caller's bound
// bytes, the counter and whether it is the last frame. A reordered, dropped,
// changed or truncated frame, or bytes after the last frame, fail the read.
//
// Frames are sealed and opened on several cores at once and reach their
// destination in order. At most a few frames per core are in memory: the
// stream is never held whole. Nothing here flushes to disk.
package sealed

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
)

// chunkSize is the frame size of stored request text.
const chunkSize = 64 << 10

// Chunk is the frame size of stored request text; the runtime's text store
// seals with it.
const Chunk = chunkSize

// keyBytes is the size of a data key.
const keyBytes = 32

// SaltBytes is the size of a stream's salt.
const SaltBytes = 4

// maxFrame bounds a stream's frame size.
const maxFrame = 64 << 20

// ErrDamaged is a stream that does not open: a frame changed, reordered,
// dropped or truncated, or bytes after the last frame.
var ErrDamaged = errors.New("sealed: the stream is damaged")

// NewKey returns a fresh data key and salt.
func NewKey() (key []byte, salt [SaltBytes]byte, err error) {
	key = make([]byte, keyBytes)
	if _, err = rand.Read(key); err != nil {
		return nil, salt, err
	}
	_, err = rand.Read(salt[:])
	return key, salt, err
}

// Stream holds the AEAD, salt, bound bytes and frame size of one stream.
type Stream struct {
	aead  cipher.AEAD
	salt  [SaltBytes]byte
	bound []byte
	frame int
}

// New returns the stream sealed under key with salt and bound, in frames of
// frame plaintext bytes.
func New(key []byte, salt [SaltBytes]byte, bound []byte, frame int) (*Stream, error) {
	if len(key) != keyBytes {
		return nil, errors.New("sealed: a data key is 32 bytes")
	}
	if frame < 1 || frame > maxFrame {
		return nil, errors.New("sealed: the frame size is out of range")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Stream{aead: aead, salt: salt, bound: append([]byte(nil), bound...), frame: frame}, nil
}

// workers is how many frames are sealed or opened at once.
func workers() int { return max(runtime.GOMAXPROCS(0), 1) }

func (s *Stream) nonce(count uint64) []byte {
	n := make([]byte, 0, 12)
	n = append(n, s.salt[:]...)
	return binary.BigEndian.AppendUint64(n, count)
}

func (s *Stream) aad(count uint64, last bool) []byte {
	a := make([]byte, 0, len(s.bound)+9)
	a = append(a, s.bound...)
	a = binary.BigEndian.AppendUint64(a, count)
	if last {
		return append(a, 1)
	}
	return append(a, 0)
}

// sealedFrame is the largest ciphertext of one frame.
func (s *Stream) sealedFrame() int { return s.frame + s.aead.Overhead() }

// job is one frame on its way: its plaintext or ciphertext, and where its
// result arrives.
type job struct {
	count uint64
	in    []byte
	// buf is the pooled buffer in lies in, when it is one.
	buf  *[]byte
	last bool
	done chan result
}

type result struct {
	out  []byte
	last bool
	err  error
}

// Seal reads src to its end and writes it to out as frames.
func (s *Stream) Seal(ctx context.Context, src io.Reader, out io.Writer) error {
	n := workers()
	plain := sync.Pool{New: func() any { b := make([]byte, s.frame); return &b }}
	sealed := sync.Pool{New: func() any { b := make([]byte, 0, 4+s.sealedFrame()); return &b }}
	jobs := make(chan job, n)
	order := make(chan job, n)
	stop := make(chan struct{})
	var group sync.WaitGroup
	for range n {
		group.Go(func() {
			for j := range jobs {
				bp := sealed.Get().(*[]byte)
				frame := s.aead.Seal((*bp)[:4], s.nonce(j.count), j.in, s.aad(j.count, j.last))
				binary.BigEndian.PutUint32(frame, uint32(len(frame)-4))
				clear(j.in)
				plain.Put(j.buf)
				j.done <- result{out: frame}
			}
		})
	}
	// The reader cuts src into frames in order.
	readErr := make(chan error, 1)
	go func() {
		defer close(order)
		defer close(jobs)
		for count := uint64(0); ; count++ {
			if err := ctx.Err(); err != nil {
				readErr <- err
				return
			}
			bp := plain.Get().(*[]byte)
			got, err := io.ReadFull(src, *bp)
			last := err != nil
			if last && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				readErr <- err
				return
			}
			j := job{count: count, in: (*bp)[:got], buf: bp, last: last, done: make(chan result, 1)}
			select {
			case jobs <- j:
			case <-stop:
				readErr <- nil
				return
			}
			select {
			case order <- j:
			case <-stop:
				readErr <- nil
				return
			}
			if last {
				readErr <- nil
				return
			}
		}
	}()
	var werr error
	ended := false
	for j := range order {
		r := <-j.done
		if werr != nil {
			continue
		}
		if _, err := out.Write(r.out); err != nil {
			werr = err
			close(stop)
		}
		spent := r.out[:0]
		sealed.Put(&spent)
		ended = j.last
	}
	group.Wait()
	if err := <-readErr; err != nil {
		return err
	}
	if werr != nil {
		return werr
	}
	if !ended {
		return errors.New("sealed: the stream ended without its last frame")
	}
	return nil
}

// Writer seals what is written to it onto out. Close seals the last frame
// and waits for every frame to reach out; a stream without Close reads as
// truncated.
type Writer struct {
	pipe *io.PipeWriter
	done chan error
	err  error
}

// Writer returns a writer that seals onto out on several cores.
func (s *Stream) Writer(ctx context.Context, out io.Writer) *Writer {
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.Seal(ctx, r, out)
		r.CloseWithError(errors.Join(err, errors.New("sealed: the stream stopped")))
		done <- err
	}()
	return &Writer{pipe: w, done: done}
}

func (w *Writer) Write(p []byte) (int, error) {
	n, err := w.pipe.Write(p)
	if err != nil {
		w.Close()
		if w.err != nil {
			return n, w.err
		}
	}
	return n, err
}

// Close seals the last frame. It does not close out.
func (w *Writer) Close() error {
	if w.done != nil {
		//unchecked: closing the write end of a pipe does not fail
		w.pipe.Close()
		w.err = <-w.done
		w.done = nil
	}
	return w.err
}

// Reader opens a stream's frames on several cores and reads their
// plaintext in order. It reports io.EOF only after the last frame, with
// nothing after it; anything else is ErrDamaged.
type Reader struct {
	order chan job
	stop  chan struct{}
	once  sync.Once
	// frames holds the buffers frames are read and opened in, reused once
	// their plaintext is read.
	frames sync.Pool
	plain  []byte
	// held is the buffer plain lies in, returned to frames once read.
	held   *[]byte
	ended  bool
	err    error
	worker sync.WaitGroup
}

// Reader starts reading the frames of in. Close ends it.
func (s *Stream) Reader(in io.Reader) *Reader {
	n := workers()
	r := &Reader{order: make(chan job, n), stop: make(chan struct{})}
	r.frames.New = func() any { b := make([]byte, s.sealedFrame()); return &b }
	jobs := make(chan job, n)
	for range n {
		r.worker.Go(func() {
			for j := range jobs {
				// Only the last frame holds less than a full frame, and its
				// associated data says so: a frame cut short fails.
				last := len(j.in) < s.sealedFrame()
				res := result{err: ErrDamaged}
				if plain, err := s.aead.Open(j.in[:0], s.nonce(j.count), j.in, s.aad(j.count, last)); err == nil {
					res = result{out: plain, last: last}
				}
				j.done <- res
			}
		})
	}
	go func() {
		defer close(r.order)
		defer close(jobs)
		for count := uint64(0); ; count++ {
			var size [4]byte
			got, err := io.ReadFull(in, size[:])
			if got == 0 && errors.Is(err, io.EOF) {
				return
			}
			j := job{count: count, done: make(chan result, 1)}
			if err == nil {
				length := binary.BigEndian.Uint32(size[:])
				if length < uint32(s.aead.Overhead()) || length > uint32(s.sealedFrame()) {
					err = ErrDamaged
				} else {
					j.buf = r.frames.Get().(*[]byte)
					j.in = (*j.buf)[:length]
					_, err = io.ReadFull(in, j.in)
				}
			}
			if err != nil {
				j.done <- result{err: ErrDamaged}
				select {
				case r.order <- j:
				case <-r.stop:
				}
				return
			}
			select {
			case jobs <- j:
			case <-r.stop:
				return
			}
			select {
			case r.order <- j:
			case <-r.stop:
				return
			}
		}
	}()
	return r
}

func (r *Reader) Read(p []byte) (int, error) {
	if err := r.fill(); err != nil {
		return 0, err
	}
	n := copy(p, r.plain)
	r.plain = r.plain[n:]
	return n, nil
}

// CopyTo writes the next n bytes of plaintext to w straight from the opened
// frames. A stream that ends first is ErrDamaged.
func (r *Reader) CopyTo(w io.Writer, n int64) (int64, error) {
	var written int64
	for written < n {
		if err := r.fill(); err != nil {
			if err == io.EOF {
				err = ErrDamaged
			}
			return written, err
		}
		take := r.plain[:min(int64(len(r.plain)), n-written)]
		m, err := w.Write(take)
		written += int64(m)
		r.plain = r.plain[m:]
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// fill makes plain hold the next unread plaintext, returning the read
// buffer to the pool first.
func (r *Reader) fill() error {
	if len(r.plain) == 0 && r.held != nil {
		r.frames.Put(r.held)
		r.held = nil
	}
	for len(r.plain) == 0 {
		if r.err != nil {
			return r.err
		}
		j, ok := <-r.order
		switch {
		case !ok && r.ended:
			r.err = io.EOF
		case !ok:
			// The stream stopped before its last frame.
			r.err = ErrDamaged
		case r.ended:
			// Nothing may follow the last frame.
			<-j.done
			r.err = ErrDamaged
		default:
			res := <-j.done
			if res.err != nil {
				r.err = res.err
			} else {
				r.plain, r.ended, r.held = res.out, res.last, j.buf
			}
		}
	}
	return nil
}

// Close stops the reading and waits for the frames in flight. It does not
// close the source.
func (r *Reader) Close() error {
	r.once.Do(func() { close(r.stop) })
	for j := range r.order {
		<-j.done
	}
	r.worker.Wait()
	return nil
}

// FrameAt opens frame k of a stream stored in r, using buf for its
// ciphertext, and returns its plaintext, which lies in buf. Frames sit at
// fixed offsets, so a stored stream reads at any plaintext offset.
func (s *Stream) FrameAt(r io.ReaderAt, k int64, buf []byte) ([]byte, error) {
	off := k * int64(4+s.sealedFrame())
	var head [4]byte
	if _, err := r.ReadAt(head[:], off); err != nil {
		return nil, ErrDamaged
	}
	n := int(binary.BigEndian.Uint32(head[:]))
	if n < s.aead.Overhead() || n > s.sealedFrame() {
		return nil, ErrDamaged
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if got, err := r.ReadAt(buf, off+4); got != n && err != nil {
		return nil, ErrDamaged
	}
	last := n < s.sealedFrame()
	plain, err := s.aead.Open(buf[:0], s.nonce(uint64(k)), buf, s.aad(uint64(k), last))
	if err != nil {
		return nil, ErrDamaged
	}
	return plain, nil
}

// FramePlain is the plaintext size of every frame but the last.
func (s *Stream) FramePlain() int { return s.frame }
