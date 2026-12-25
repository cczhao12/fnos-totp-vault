package main

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 附录 B 测试向量（8 位）：SHA1 / SHA256 / SHA512
	b32 := func(s string) string {
		return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(s))
	}
	cases := []struct {
		algo   string
		secret string
		unix   int64
		want   string
	}{
		{"SHA1", b32("12345678901234567890"), 59, "94287082"},
		{"SHA1", b32("12345678901234567890"), 1111111109, "07081804"},
		{"SHA256", b32("12345678901234567890123456789012"), 59, "46119246"},
		{"SHA512", b32("1234567890123456789012345678901234567890123456789012345678901234"), 59, "90693936"},
	}
	for _, c := range cases {
		s := service{Secret: c.secret, OTP: otp{Digits: 8, Period: 30, Algorithm: c.algo, TokenType: "TOTP"}}
		got, err := totp(s, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("%s: %v", c.algo, err)
		}
		if got != c.want {
			t.Errorf("%s t=%d = %s, want %s", c.algo, c.unix, got, c.want)
		}
	}
}

func TestTOTPSixDigitsAndSpaces(t *testing.T) {
	// 小写 + 带空格 + 无填充的密钥写法
	s := service{Secret: "gezd gnbv gy3t qojq gezd gnbv gy3t qojq", OTP: otp{Digits: 6, Period: 30}}
	got, err := totp(s, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	// RFC 6238 SHA1 向量 94287082 的后 6 位
	if got != "287082" {
		t.Errorf("got %s, want 287082", got)
	}
}

func TestParse2fas(t *testing.T) {
	data := []byte(`{"schemaVersion":1,"servicesEncrypted":null,"services":[
		{"name":"GitHub","secret":"JBSWY3DPEHPK3PXP","otp":{"label":"github.com","account":"me","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}
	]}`)
	base, services, err := parse2fas(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(services) != 1 {
		t.Fatalf("services = %d, want 1", len(services))
	}
	if _, ok := base["schemaVersion"]; !ok {
		t.Errorf("schemaVersion not kept")
	}
	if _, ok := base["servicesEncrypted"]; !ok {
		t.Errorf("servicesEncrypted not kept")
	}
}

func TestParse2fasEncryptedRejected(t *testing.T) {
	_, _, err := parse2fas([]byte(`{"servicesEncrypted":"abc==:def=="}`))
	if err == nil {
		t.Fatal("expected error for encrypted backup")
	}
}

const sample2fas = `{"schemaVersion":1,"appVersionName":"5.0.0","services":[
	{"name":"A","secret":"JBSWY3DPEHPK3PXP","otp":{"account":"a","issuer":"A","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}},
	{"name":"B","secret":"KRSXG5CTMVRXEZLU","otp":{"account":"b","issuer":"B","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}
]}`

func TestVaultSaveAndLoad(t *testing.T) {
	t.Setenv("TOTPVAULT_DATA", t.TempDir())
	base, services, err := parse2fas([]byte(sample2fas))
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Vault{Base: base, Services: services}).save("1000"); err != nil {
		t.Fatal(err)
	}
	v, err := loadVault("1000")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Services) != 2 {
		t.Fatalf("services = %d, want 2", len(v.Services))
	}
	if string(v.Base["appVersionName"]) != `"5.0.0"` {
		t.Errorf("base field lost: %s", v.Base["appVersionName"])
	}
}

func TestVaultPerUserIsolation(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TOTPVAULT_DATA", root)

	base, services, _ := parse2fas([]byte(sample2fas))
	if err := (&Vault{Base: base, Services: services[:1]}).save("1000"); err != nil {
		t.Fatal(err)
	}
	v, err := loadVault("1001")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Services) != 0 {
		t.Fatalf("user 1001 sees %d services, want 0", len(v.Services))
	}
	v2, _ := loadVault("1000")
	if len(v2.Services) != 1 {
		t.Fatalf("user 1000 sees %d services, want 1", len(v2.Services))
	}
}

func TestLegacyVaultMigration(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TOTPVAULT_DATA", root)
	if err := os.WriteFile(filepath.Join(root, "vault.json"), []byte(sample2fas), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := loadVault("1000")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Services) != 2 {
		t.Fatalf("migrated services = %d, want 2", len(v.Services))
	}
	if _, err := os.Stat(filepath.Join(root, "vault.json")); !os.IsNotExist(err) {
		t.Errorf("legacy vault.json should be moved away")
	}
	if _, err := os.Stat(vaultPath("1000")); err != nil {
		t.Errorf("per-user vault missing: %v", err)
	}
}

func TestHandlerRequiresGatewayUser(t *testing.T) {
	t.Setenv("TOTPVAULT_DATA", t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/app/totpvault/api/codes", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != 401 {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestHandlerPrefixAndCSRF(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TOTPVAULT_DATA", root)

	// 导入必须带自定义头
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("file", "backup.2fas")
	_, _ = fw.Write([]byte(sample2fas))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/app/totpvault/api/import", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Trim-Userid", "1000")
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != 403 {
		t.Fatalf("import without header status = %d, want 403", rec.Code)
	}

	body.Reset()
	mw = multipart.NewWriter(&body)
	fw, _ = mw.CreateFormFile("file", "backup.2fas")
	_, _ = fw.Write([]byte(sample2fas))
	_ = mw.Close()
	req = httptest.NewRequest(http.MethodPost, "/app/totpvault/api/import", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Trim-Userid", "1000")
	req.Header.Set("X-Requested-With", "totpvault")
	rec = httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != 200 {
		t.Fatalf("import status = %d: %s", rec.Code, rec.Body.String())
	}

	// 带网关前缀与不带前缀都能读到同一账号的数据
	for _, p := range []string{"/app/totpvault/api/codes", "/api/codes"} {
		req = httptest.NewRequest(http.MethodGet, p, nil)
		req.Header.Set("X-Trim-Userid", "1000")
		rec = httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s status = %d", p, rec.Code)
		}
	}
	req = httptest.NewRequest(http.MethodGet, "/app/totpvault/api/codes", nil)
	req.Header.Set("X-Trim-Userid", "1000")
	rec = httptest.NewRecorder()
	handler(rec, req)
	var out struct {
		Count   int     `json:"count"`
		Entries []entry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Count != 2 || len(out.Entries[0].Code) != 6 || len(out.Entries[0].NextCode) != 6 {
		t.Fatalf("unexpected codes response: %s", rec.Body.String())
	}

	// 另一个账号看不到
	req = httptest.NewRequest(http.MethodGet, "/app/totpvault/api/codes", nil)
	req.Header.Set("X-Trim-Userid", "1001")
	rec = httptest.NewRecorder()
	handler(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Count != 0 {
		t.Fatalf("user 1001 should have 0 entries: %s", rec.Body.String())
	}
}
