package db

import (
	"strings"
	"testing"
)

// The Mullvad account number is the credential itself, so the property that
// matters is not "it round-trips" but "it is not readable at rest and does not
// decrypt with a different master key". Both are asserted against a live
// PostgreSQL because the ciphertext lives in the settings table.
func TestVPNSecretStoreEncryptsAtRest(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	master := []byte("0123456789abcdef0123456789abcdef")
	st := NewVPNSecretStore(d, master)
	t.Cleanup(func() {
		_ = st.SetAccount("")
		_ = st.SetPrivateKey("")
	})
	_ = st.SetAccount("")
	_ = st.SetPrivateKey("")

	const account = "1234567890123456"
	const privKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	if err := st.SetAccount(account); err != nil {
		t.Fatalf("set account: %v", err)
	}
	if err := st.SetPrivateKey(privKey); err != nil {
		t.Fatalf("set private key: %v", err)
	}
	got, err := st.Account()
	if err != nil || got != account {
		t.Fatalf("account round-trip: got %q, err %v", got, err)
	}
	gotKey, err := st.PrivateKey()
	if err != nil || gotKey != privKey {
		t.Fatalf("private key round-trip: got %q, err %v", gotKey, err)
	}

	raw, ok, err := d.GetSetting(SettingVPNAccountEnc)
	if err != nil || !ok {
		t.Fatalf("read stored account: ok=%v err=%v", ok, err)
	}
	if strings.Contains(raw, account) {
		t.Fatalf("account number is stored in the clear: %q", raw)
	}
	if !strings.HasPrefix(raw, secretPrefix) {
		t.Fatalf("stored value does not carry the gcm1 prefix: %q", raw)
	}

	// A different master key must fail closed, not return garbage.
	other := NewVPNSecretStore(d, []byte("ffffffffffffffffffffffffffffffff"))
	if _, err := other.Account(); err == nil {
		t.Fatal("a different master key decrypted the account number")
	}

	// No master key at all must refuse to write rather than fall back to plaintext.
	none := NewVPNSecretStore(d, nil)
	if err := none.SetAccount("9999999999999999"); err == nil {
		t.Fatal("store without a master key accepted a secret")
	}
}

func TestVPNSecretsKeyIsDomainSeparated(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef")
	if string(VPNSecretsKey(master)) == string(CredentialSecretKey(master)) {
		t.Fatal("vpn and credential keys are identical; a ciphertext would be portable between stores")
	}
	if len(VPNSecretsKey(master)) != 32 {
		t.Fatalf("derived key is %d bytes, want 32", len(VPNSecretsKey(master)))
	}
}
