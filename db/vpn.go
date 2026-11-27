package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"time"
)

// VPN settings that are secrets at rest: the Mullvad account number (it IS the
// credential — anyone holding it can spend the account) and the WireGuard private
// key. Both live in the settings key/value table encrypted with AES-GCM, keyed by a
// domain-separated slice of the master key, exactly like session and credential
// secrets. There is no plaintext fallback: if the master key is missing the store
// refuses to write rather than persist a credential in the clear.

const (
	// SettingVPNAccountEnc / SettingVPNPrivateKeyEnc hold gcm1: base64 blobs.
	SettingVPNAccountEnc    = "vpn_account_enc"
	SettingVPNPrivateKeyEnc = "vpn_private_key_enc"
	SettingVPNTunnelAddress = "vpn_tunnel_address" // 10.64.0.x/32 assigned by Mullvad
	SettingVPNCountry       = "vpn_country"        // SERVER_COUNTRIES
	SettingVPNMode          = "vpn_mode"           // off | vpn | rules
	SettingVPNRules         = "vpn_rules"          // JSON rule list for the router
	SettingVPNBrowserEgress = "vpn_browser_egress" // auto | vpn | global | direct | capture
	SettingVPNPreviousProxy = "vpn_previous_proxy"
	SettingVPNAutoConnect   = "vpn_auto_connect"
	SettingVPNDeviceID      = "vpn_device_id" // Mullvad device created for this key (freed on rotate)

	// Adaptive exit rotation. The policy watches edge block signals (WAF pages,
	// challenges, rate limits) and moves the tunnel to a different country when the
	// current exit is burned. The tool/API can also rotate explicitly.
	SettingVPNAutoRotate     = "vpn_auto_rotate"     // "1"/"0" (default on)
	SettingVPNRotateCooldown = "vpn_rotate_cooldown" // seconds between automatic rotations (default 600)
	SettingVPNRotateMaxHour  = "vpn_rotate_max_hour" // max rotations per rolling hour, automatic + explicit (default 6)
	SettingVPNRotateLastAt   = "vpn_rotate_last_at"  // unix seconds of the last successful rotation
	SettingVPNRotateLog      = "vpn_rotate_log"      // JSON list of recent rotations (capped)
)

// VPNSecretsKey derives the VPN encryption key: same construction as the session
// and credential keys (SHA-256 over a domain label plus the master key), with its
// own label so a VPN ciphertext is useless against the other two stores.
func VPNSecretsKey(master []byte) []byte {
	sum := sha256.Sum256(append([]byte("kestrel/vpn/v1\x00"), master...))
	return sum[:]
}

// VPNSecretStore persists the two VPN secrets in the settings table.
type VPNSecretStore struct {
	d   *DB
	key []byte
}

// NewVPNSecretStore builds the store from the master key (jwt.key contents).
func NewVPNSecretStore(d *DB, masterKey []byte) *VPNSecretStore {
	var key []byte
	if len(masterKey) > 0 {
		key = VPNSecretsKey(masterKey)
	}
	return &VPNSecretStore{d: d, key: key}
}

func (s *VPNSecretStore) encrypt(plain string) (string, error) {
	if len(s.key) != 32 {
		return "", fmt.Errorf("vpn encryption key not initialized, refusing to persist plaintext")
	}
	gcm, err := newGCM(s.key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func (s *VPNSecretStore) decrypt(stored string) (string, error) {
	if strings.TrimSpace(stored) == "" {
		return "", nil
	}
	if len(s.key) != 32 {
		return "", fmt.Errorf("vpn encryption key not initialized, cannot decrypt")
	}
	if !hasPrefix(stored, secretPrefix) {
		return "", fmt.Errorf("unknown vpn secret format (missing gcm1: prefix), refusing to read as plaintext")
	}
	raw, err := base64.StdEncoding.DecodeString(stored[len(secretPrefix):])
	if err != nil {
		return "", fmt.Errorf("vpn secret base64 decode failed: %w", err)
	}
	gcm, err := newGCM(s.key)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("vpn secret ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("vpn secret decryption failed (key mismatch or data tampered): %w", err)
	}
	return string(plain), nil
}

// ProbeVPN reports the configured egress mode without opening the app's DB
// handle (which migrates). Used by `kestrel doctor`, which must stay read-only.
func ProbeVPN(dsn string) (mode, country string, accountSet, keySet bool, err error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return "", "", false, false, err
	}
	defer sqlDB.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(ctx); err != nil {
		return "", "", false, false, err
	}
	var exists bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT to_regclass('settings') IS NOT NULL`).Scan(&exists); err != nil {
		return "", "", false, false, err
	}
	if !exists {
		return "", "", false, false, nil
	}
	rows, err := sqlDB.QueryContext(ctx, `SELECT key, value FROM settings WHERE key = ANY($1)`,
		[]string{SettingVPNMode, SettingVPNCountry, SettingVPNAccountEnc, SettingVPNPrivateKeyEnc})
	if err != nil {
		return "", "", false, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return "", "", false, false, err
		}
		has := strings.TrimSpace(v) != ""
		switch k {
		case SettingVPNMode:
			mode = v
		case SettingVPNCountry:
			country = v
		case SettingVPNAccountEnc:
			accountSet = has
		case SettingVPNPrivateKeyEnc:
			keySet = has
		}
	}
	return mode, country, accountSet, keySet, rows.Err()
}

// SetAccount stores the Mullvad account number (encrypted). Empty clears it.
func (s *VPNSecretStore) SetAccount(account string) error {
	return s.setSecret(SettingVPNAccountEnc, strings.TrimSpace(account))
}

// Account returns the decrypted account number, or "" when unset.
func (s *VPNSecretStore) Account() (string, error) {
	return s.getSecret(SettingVPNAccountEnc)
}

// SetPrivateKey stores the WireGuard private key (encrypted). Empty clears it.
func (s *VPNSecretStore) SetPrivateKey(key string) error {
	return s.setSecret(SettingVPNPrivateKeyEnc, strings.TrimSpace(key))
}

// PrivateKey returns the decrypted WireGuard private key, or "" when unset.
func (s *VPNSecretStore) PrivateKey() (string, error) {
	return s.getSecret(SettingVPNPrivateKeyEnc)
}

func (s *VPNSecretStore) setSecret(settingKey, plain string) error {
	if plain == "" {
		return s.d.SetSetting(settingKey, "")
	}
	enc, err := s.encrypt(plain)
	if err != nil {
		return err
	}
	return s.d.SetSetting(settingKey, enc)
}

func (s *VPNSecretStore) getSecret(settingKey string) (string, error) {
	raw, ok, err := s.d.GetSetting(settingKey)
	if err != nil || !ok {
		return "", err
	}
	return s.decrypt(raw)
}
