//go:build !windows

package credentials

import "os"

func replaceHolderState(staged, path string) error {
	return os.Rename(staged, path)
}
