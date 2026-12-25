//go:build darwin && cgo

package keychain

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

static OSStatus varco_kc_get(const char *service, const char *account, unsigned char **out_buf, size_t *out_len) {
	CFStringRef cfService = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
	CFStringRef cfAccount = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
	if (!cfService || !cfAccount) {
		if (cfService) CFRelease(cfService);
		if (cfAccount) CFRelease(cfAccount);
		return errSecAllocate;
	}

	const void *keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit };
	const void *vals[] = { kSecClassGenericPassword, cfService, cfAccount, kCFBooleanTrue, kSecMatchLimitOne };
	CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

	CFTypeRef result = NULL;
	OSStatus status = SecItemCopyMatching(query, &result);
	CFRelease(query);
	CFRelease(cfService);
	CFRelease(cfAccount);

	if (status != errSecSuccess) {
		return status;
	}
	if (!result || CFGetTypeID(result) != CFDataGetTypeID()) {
		if (result) CFRelease(result);
		return errSecDecode;
	}

	CFDataRef data = (CFDataRef)result;
	CFIndex len = CFDataGetLength(data);
	unsigned char *buf = (unsigned char *)malloc((size_t)len);
	if (!buf) {
		CFRelease(result);
		return errSecAllocate;
	}
	memcpy(buf, CFDataGetBytePtr(data), (size_t)len);
	CFRelease(result);
	*out_buf = buf;
	*out_len = (size_t)len;
	return errSecSuccess;
}

static OSStatus varco_kc_add(const char *service, const char *account, const unsigned char *buf, size_t len) {
	CFStringRef cfService = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
	CFStringRef cfAccount = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
	CFDataRef cfData = CFDataCreate(kCFAllocatorDefault, buf, (CFIndex)len);
	if (!cfService || !cfAccount || !cfData) {
		if (cfService) CFRelease(cfService);
		if (cfAccount) CFRelease(cfAccount);
		if (cfData) CFRelease(cfData);
		return errSecAllocate;
	}

	const void *keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData, kSecAttrAccessible };
	const void *vals[] = {
		kSecClassGenericPassword,
		cfService,
		cfAccount,
		cfData,
		kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
	};
	CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 5,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

	OSStatus status = SecItemAdd(attrs, NULL);
	CFRelease(attrs);
	CFRelease(cfService);
	CFRelease(cfAccount);
	CFRelease(cfData);
	return status;
}

static OSStatus varco_kc_delete(const char *service, const char *account) {
	CFStringRef cfService = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
	CFStringRef cfAccount = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
	if (!cfService || !cfAccount) {
		if (cfService) CFRelease(cfService);
		if (cfAccount) CFRelease(cfAccount);
		return errSecAllocate;
	}

	const void *keys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
	const void *vals[] = { kSecClassGenericPassword, cfService, cfAccount };
	CFDictionaryRef query = CFDictionaryCreate(kCFAllocatorDefault, keys, vals, 3,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

	OSStatus status = SecItemDelete(query);
	CFRelease(query);
	CFRelease(cfService);
	CFRelease(cfAccount);
	return status;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

type DarwinProvider struct {
	Service string
	Account string
}

func NewDefaultProvider() KeyProvider {
	return &DarwinProvider{
		Service: DefaultService,
		Account: DefaultAccount,
	}
}

func (p *DarwinProvider) serviceAndAccount() (string, string) {
	svc := p.Service
	if svc == "" {
		svc = DefaultService
	}
	acct := p.Account
	if acct == "" {
		acct = DefaultAccount
	}
	return svc, acct
}

func (p *DarwinProvider) LoadOrCreateKEK() ([]byte, error) {
	svc, acct := p.serviceAndAccount()
	key, err := p.load(svc, acct)
	if err == nil {
		if len(key) != KEKSize {
			clear(key)
			return nil, fmt.Errorf("macOS keychain item %s/%s has invalid length %d", svc, acct, len(key))
		}
		return key, nil
	}
	if err != ErrKeyNotFound {
		return nil, err
	}

	fresh, err := generateKEK()
	if err != nil {
		return nil, err
	}
	if addErr := p.add(svc, acct, fresh); addErr != nil {
		clear(fresh)
		// Handle concurrent creation race by retrying load once.
		if loaded, loadErr := p.load(svc, acct); loadErr == nil && len(loaded) == KEKSize {
			return loaded, nil
		}
		return nil, addErr
	}
	return fresh, nil
}

func (p *DarwinProvider) DeleteKEK() error {
	svc, acct := p.serviceAndAccount()
	cSvc := C.CString(svc)
	cAcct := C.CString(acct)
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))

	status := C.varco_kc_delete(cSvc, cAcct)
	if status == C.errSecSuccess || status == C.errSecItemNotFound {
		return nil
	}
	return fmt.Errorf("macOS keychain delete failed (OSStatus %d)", int(status))
}

func (p *DarwinProvider) load(svc, acct string) ([]byte, error) {
	cSvc := C.CString(svc)
	cAcct := C.CString(acct)
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))

	var outBuf *C.uchar
	var outLen C.size_t
	status := C.varco_kc_get(cSvc, cAcct, &outBuf, &outLen)
	if status == C.errSecItemNotFound {
		return nil, ErrKeyNotFound
	}
	if status != C.errSecSuccess {
		return nil, fmt.Errorf("macOS keychain read failed (OSStatus %d)", int(status))
	}
	defer func() {
		if outBuf != nil {
			C.memset(unsafe.Pointer(outBuf), 0, outLen)
			C.free(unsafe.Pointer(outBuf))
		}
	}()

	key := C.GoBytes(unsafe.Pointer(outBuf), C.int(outLen))
	return key, nil
}

func (p *DarwinProvider) add(svc, acct string, key []byte) error {
	cSvc := C.CString(svc)
	cAcct := C.CString(acct)
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))

	status := C.varco_kc_add(cSvc, cAcct, (*C.uchar)(unsafe.Pointer(&key[0])), C.size_t(len(key)))
	if status != C.errSecSuccess {
		return fmt.Errorf("macOS keychain add failed (OSStatus %d)", int(status))
	}
	return nil
}
