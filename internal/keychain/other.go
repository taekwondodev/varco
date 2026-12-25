//go:build !darwin || !cgo

package keychain

import "errors"

func NewDefaultProvider() KeyProvider {
	return unsupportedProvider{}
}

type unsupportedProvider struct{}

func (unsupportedProvider) LoadOrCreateKEK() ([]byte, error) {
	return nil, errors.New("macOS keychain provider requires darwin with cgo enabled")
}

func (unsupportedProvider) DeleteKEK() error {
	return errors.New("macOS keychain provider requires darwin with cgo enabled")
}
