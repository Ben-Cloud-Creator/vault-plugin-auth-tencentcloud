package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/vault-plugin-auth-tencentcloud/tools"
)

const (
	vaultAddrEnv      = "VAULT_ADDR"
	httpLoginTokenEnv = "HTTPLOGIN_AUTH_TOKEN"
	maxRequestBytes   = 1 << 20
	maxResponseBytes  = 1 << 20
)

var vaultHTTPClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type loginRequestPayload struct {
	Region    string `json:"region"`
	RoleName  string `json:"role_name"`
	VaultAddr string `json:"vault_addr,omitempty"`
	SecretID  string `json:"secret_id"`
	SecretKey string `json:"secret_key"`
	Token     string `json:"token"`
}

/*
Test auth through http api.

VAULT_ADDR is a server-side configuration and must not be supplied by the caller.
The optional vault_addr JSON field is accepted for backward compatibility but ignored.

	export VAULT_ADDR=http://127.0.0.1:8200
	curl \
	 --request POST \
	 --data '{"region":"","role_name":"","secret_id":"","secret_key":"","token":""}' \
	 http://127.0.0.1:8088/login
*/
func LoginServer(w http.ResponseWriter, req *http.Request) {
	if !authorize(req) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	payload, err := parseLoginPayload(w, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	vaultLoginURL, err := buildVaultLoginURL(os.Getenv(vaultAddrEnv))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	loginData := tools.GenerateLoginDataV2(payload.RoleName, payload.Region, payload.SecretID, payload.SecretKey, payload.Token)
	body, err := json.Marshal(loginData)
	if err != nil {
		http.Error(w, "failed to build login payload", http.StatusInternalServerError)
		return
	}

	loginReq, err := http.NewRequestWithContext(req.Context(), http.MethodPost, vaultLoginURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "failed to build vault request", http.StatusInternalServerError)
		return
	}
	loginReq.Header.Set("Content-Type", "application/json")

	resp, err := vaultHTTPClient.Do(loginReq)
	if err != nil {
		http.Error(w, "failed to request vault", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	fmt.Printf("response status code: %d\n", resp.StatusCode)

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		http.Error(w, "failed to read vault response", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// GetLoginData returns the Vault login payload without making outbound requests.
func GetLoginData(w http.ResponseWriter, req *http.Request) {
	if !authorize(req) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	payload, err := parseLoginPayload(w, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	loginData := tools.GenerateLoginDataV2(payload.RoleName, payload.Region, payload.SecretID, payload.SecretKey, payload.Token)
	writeJSON(w, loginData)
}

func parseLoginPayload(w http.ResponseWriter, req *http.Request) (*loginRequestPayload, error) {
	if req.Method != http.MethodPost {
		return nil, errors.New("only POST is allowed")
	}

	req.Body = http.MaxBytesReader(w, req.Body, maxRequestBytes)
	decoder := json.NewDecoder(req.Body)
	decoder.DisallowUnknownFields()

	payload := new(loginRequestPayload)
	if err := decoder.Decode(payload); err != nil {
		return nil, fmt.Errorf("invalid json payload: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("invalid json payload")
	}

	if payload.Region == "" {
		return nil, errors.New("region must be set")
	}
	if payload.RoleName == "" {
		return nil, errors.New("role_name must be set")
	}
	if payload.SecretID == "" {
		return nil, errors.New("secret_id must be set")
	}
	if payload.SecretKey == "" {
		return nil, errors.New("secret_key must be set")
	}
	if payload.Token == "" {
		return nil, errors.New("token must be set")
	}

	return payload, nil
}

func buildVaultLoginURL(vaultAddr string) (string, error) {
	if strings.TrimSpace(vaultAddr) == "" {
		return "", fmt.Errorf("%s must be configured on the server", vaultAddrEnv)
	}

	u, err := url.Parse(vaultAddr)
	if err != nil {
		return "", fmt.Errorf("invalid %s", vaultAddrEnv)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%s must use http or https", vaultAddrEnv)
	}
	if u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid %s host", vaultAddrEnv)
	}

	u.Path = strings.TrimRight(u.Path, "/") + "/v1/auth/tencentcloud/login"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func authorize(req *http.Request) bool {
	expected := os.Getenv(httpLoginTokenEnv)
	if expected == "" {
		return true
	}
	return req.Header.Get("Authorization") == "Bearer "+expected
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
	}
}

func main() {
	http.HandleFunc("/login", LoginServer)
	http.HandleFunc("/getLoginData", GetLoginData)
	fmt.Println("server start now ！！！！")
	err := http.ListenAndServe(":8088", nil)
	if err != nil {
		log.Fatal("ListenAndServe: ", err)
	}
}
