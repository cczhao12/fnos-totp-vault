package main

import (
	"encoding/base32"
	"testing"
	"time"
)

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 附录 B 测试向量（8 位）：SHA1 / SHA256 / SHA512
	b32 := func(s string) string { return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(s)) }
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

func TestVaultSaveAndLoad(t *testing.T) {
	t.Setenv("TOTPVAULT_DATA", t.TempDir())
	data := []byte(`{"schemaVersion":1,"appVersionName":"5.0.0","services":[
		{"name":"A","secret":"JBSWY3DPEHPK3PXP","otp":{"account":"a","issuer":"A","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}},
		{"name":"B","secret":"KRSXG5CTMVRXEZLU","otp":{"account":"b","issuer":"B","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}
	]}`)
	base, services, err := parse2fas(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Vault{Base: base, Services: services}).save(); err != nil {
		t.Fatal(err)
	}
	v, err := loadVault()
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