//go:build !darwin && !linux

package refresh

import "errors"

func openFilePlatform(string) (filePlatform, error) {
	return nil, errors.Join(ErrUnsupportedPlatform, ErrCoordinator)
}
