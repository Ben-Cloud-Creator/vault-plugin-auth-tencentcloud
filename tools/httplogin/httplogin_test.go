package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func validLoginPayload(vaultAddr string) string {
	return `{"region":"na-ashburn","role_name":"vaultrole001","vault_addr":"` + vaultAddr + `","secret_id":"sid","secret_key":"skey","token":"token"}`
}

func TestLoginServerUsesConfiguredVaultAddrAndIgnoresRequestVaultAddr(t *testing.T) {
	t.Setenv(httpLoginTokenEnv, "")

	var expectedVaultHit int32
	expectedVault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&expectedVaultHit, 1)
		if r.URL.Path != "/v1/auth/tencentcloud/login" {
			t.Fatalf("unexpected vault path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected vault method: %s", r.Method)
		}

		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode vault request: %v", err)
		}
		if payload["secret_id"] != "sid" || payload["secret_key"] != "skey" || payload["token"] != "token" {
			t.Fatalf("unexpected vault payload: %#v", payload)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer expectedVault.Close()
	t.Setenv(vaultAddrEnv, expectedVault.URL)

	var attackerHit int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attackerHit, 1)
		_, _ = w.Write([]byte(`{"evil":true}`))
	}))
	defer attacker.Close()

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(validLoginPayload(attacker.URL)))
	rec := httptest.NewRecorder()
	LoginServer(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d, body: %s", rec.Code, rec.Body.String())
	}
	if strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Fatalf("unexpected response body: %s", rec.Body.String())
	}
	if atomic.LoadInt32(&expectedVaultHit) != 1 {
		t.Fatalf("expected configured vault to be requested once")
	}
	if atomic.LoadInt32(&attackerHit) != 0 {
		t.Fatalf("request vault_addr must be ignored")
	}
}

func TestLoginServerRequiresServerConfiguredVaultAddr(t *testing.T) {
	t.Setenv(httpLoginTokenEnv, "")
	t.Setenv(vaultAddrEnv, "")

	var attackerHit int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attackerHit, 1)
		_, _ = w.Write([]byte(`{"evil":true}`))
	}))
	defer attacker.Close()

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(validLoginPayload(attacker.URL)))
	rec := httptest.NewRecorder()
	LoginServer(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unexpected status: %d, body: %s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&attackerHit) != 0 {
		t.Fatalf("request vault_addr must not be used when %s is not configured", vaultAddrEnv)
	}
}

func TestLoginServerRejectsUnauthorizedRequestWhenTokenConfigured(t *testing.T) {
	t.Setenv(httpLoginTokenEnv, "expected-token")
	t.Setenv(vaultAddrEnv, "http://127.0.0.1:8200")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(validLoginPayload("http://127.0.0.1:1")))
	rec := httptest.NewRecorder()
	LoginServer(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
}

func TestBuildVaultLoginURLRejectsInvalidServerConfig(t *testing.T) {
	cases := []string{
		"",
		"file:///tmp/vault.sock",
		"http://user:pass@example.com",
		"://bad-url",
	}
	for _, tc := range cases {
		if got, err := buildVaultLoginURL(tc); err == nil {
			t.Fatalf("buildVaultLoginURL(%q) = %q, nil; want error", tc, got)
		}
	}
}
