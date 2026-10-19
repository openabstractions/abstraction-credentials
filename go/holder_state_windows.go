package credentials

import (
	"context"
	"os"
	"path/filepath"

	cas "github.com/openabstractions/abstraction-cas/go"
	"github.com/openabstractions/abstraction-identity/fileid"
)

// replaceHolderState uses the native POSIX-style replacement behind
// Root.Rename when the staged file and its successor share a proved local
// directory, then flushes that directory. Every OA reader of credential state
// and items opens with FILE_SHARE_DELETE, so it keeps the previous contents and
// never delays the replace. A holder that does not share delete refuses the
// replace at once, and the caller reports that refusal without waiting.
// Other paths keep the original literal rename.
func replaceHolderState(staged, path string) error {
	dir, leaf := filepath.Dir(path), filepath.Base(path)
	if filepath.Dir(staged) == dir && len(filepath.VolumeName(path)) == 2 &&
		filepath.Clean(path) == path && fileid.SafeName(leaf) == nil {
		if root := openHolderStateRoot(dir); root != nil {
			defer root.Close()
			if err := root.Rename(filepath.Base(staged), leaf); err != nil {
				if link, ok := err.(*os.LinkError); ok {
					return &os.LinkError{Op: "rename", Old: staged, New: path, Err: link.Err}
				}
				return err
			}
			return cas.SyncDir(dir)
		}
	}
	return os.Rename(staged, path)
}

// openHolderStateRoot admits a local directory without following links,
// then binds Root to the directory whose identity the walk proved.
func openHolderStateRoot(dir string) *os.Root {
	held, err := fileid.Open(context.Background(), fileid.Self, dir, fileid.Options{Links: fileid.RefuseLinks})
	if err != nil {
		return nil
	}
	defer held.Close()
	id := held.FileID()
	if !id.IsDir() {
		return nil
	}
	root, err := os.OpenRoot(id.Path())
	if err != nil {
		return nil
	}
	dirFile, err := root.Open(".")
	if err == nil {
		bound, identityErr := fileid.FromFile(context.Background(), dirFile)
		closeErr := dirFile.Close()
		if identityErr == nil {
			matches := id.Equal(bound.FileID())
			if bound.Close() == nil && closeErr == nil && matches {
				return root
			}
		}
	}
	root.Close()
	return nil
}
