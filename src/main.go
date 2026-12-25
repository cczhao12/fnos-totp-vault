// TOTP 备份箱：极简的动态码查看器。
// 导入 2FAS（.2fas）备份后直接在页面显示动态码，并支持把备份原样导出。
// 仅使用 Go 标准库，单文件。
package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"embed"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed index.html
var page embed.FS

// ---------- 存储 ----------

var dataDir = func() string {
	if d := os.Getenv("TOTPVAULT_DATA"); d != "" {
		return d
	}
	if d := os.Getenv("TRIM_PKGVAR"); d != "" {
		return filepath.Join(d, "vault")
	}
	return "vault"
}()

func vaultPath() string { return filepath.Join(dataDir, "vault.json") }

// Vault 保存 .2fas 的顶层字段和 services 的原始对象，导出时原样还原。
type Vault struct {
	Base     map[string]json.RawMessage
	Services []json.RawMessage
}

func loadVault() (*Vault, error) {
	v := &Vault{Base: map[string]json.RawMessage{}}
	data, err := os.ReadFile(vaultPath())
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	base, services, err := parse2fas(data)
	if err != nil {
		return nil, err
	}
	v.Base, v.Services = base, services
	return v, nil
}

func (v *Vault) save() error {
	doc := make(map[string]json.RawMessage, len(v.Base)+1)
	for k, val := range v.Base {
		doc[k] = val
	}
	services, err := json.Marshal(v.Services)
	if err != nil {
		return err
	}
	doc["services"] = services
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	tmp := vaultPath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, vaultPath())
}

// parse2fas 拆出顶层字段与 services 原始数组；只接受未加密备份。
func parse2fas(data []byte) (map[string]json.RawMessage, []json.RawMessage, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("不是合法的 JSON：%v", err)
	}
	if doc == nil {
		return nil, nil, errors.New("不是合法的 JSON 对象")
	}
	raw := strings.TrimSpace(string(doc["services"]))
	if raw == "" || raw == "null" {
		if enc := strings.TrimSpace(string(doc["servicesEncrypted"])); enc != "" && enc != "null" {
			return nil, nil, errors.New("这是加密备份（servicesEncrypted），本应用只支持未加密的 .2fas")
		}
		return nil, nil, errors.New("文件里没有 services 字段，不是 2FAS 备份")
	}
	// 个别版本把 services 存成 JSON 字符串
	if strings.HasPrefix(raw, `"`) {
		var s string
		if err := json.Unmarshal(doc["services"], &s); err != nil {
			return nil, nil, err
		}
		raw = s
	}
	var services []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &services); err != nil {
		return nil, nil, fmt.Errorf("services 解析失败：%v", err)
	}
	delete(doc, "services")
	return doc, services, nil
}

// ---------- 解析 services ----------

type otp struct {
	Label     string `json:"label"`
	Account   string `json:"account"`
	Issuer    string `json:"issuer"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	Algorithm string `json:"algorithm"`
	TokenType string `json:"tokenType"`
}

type service struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
	OTP    otp    `json:"otp"`
}

func decodeService(raw json.RawMessage) (service, error) {
	var s service
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	return s, nil
}

func (s service) issuer() string { return firstNonEmpty(s.OTP.Issuer, s.Name, s.OTP.Label) }
func (s service) account() string {
	return firstNonEmpty(s.OTP.Account, s.OTP.Label, s.Name)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func dedupeKey(s service) string {
	return strings.Join([]string{s.Name, s.Secret, s.issuer(), s.account()}, "|")
}

// ---------- TOTP ----------

func decodeSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(secret)
	s = strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "").Replace(s)
	if s == "" {
		return nil, errors.New("密钥为空")
	}
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	return base32.StdEncoding.DecodeString(s)
}

func hashFor(algo string) func() hash.Hash {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "SHA256":
		return sha256.New
	case "SHA512":
		return sha512.New
	default:
		return sha1.New
	}
}

// totp 生成某个时间点的动态码（RFC 6238）。
func totp(s service, t time.Time) (string, error) {
	key, err := decodeSecret(s.Secret)
	if err != nil {
		return "", fmt.Errorf("密钥无效：%v", err)
	}
	if tt := strings.ToUpper(s.OTP.TokenType); tt != "" && tt != "TOTP" {
		return "", fmt.Errorf("不支持的类型：%s", s.OTP.TokenType)
	}
	digits := s.OTP.Digits
	if digits <= 0 || digits > 10 {
		digits = 6
	}
	period := s.OTP.Period
	if period <= 0 {
		period = 30
	}
	counter := uint64(t.Unix()) / uint64(period)

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(hashFor(s.OTP.Algorithm), key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%mod), nil
}

// ---------- HTTP ----------

type entry struct {
	Issuer    string `json:"issuer"`
	Account   string `json:"account"`
	Code      string `json:"code"`
	NextCode  string `json:"nextCode"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	Remaining int64  `json:"remaining"`
	Error     string `json:"error,omitempty"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func codesHandler(w http.ResponseWriter, r *http.Request) {
	v, err := loadVault()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	now := time.Now()
	entries := []entry{}
	for _, raw := range v.Services {
		s, err := decodeService(raw)
		e := entry{Issuer: s.issuer(), Account: s.account(), Period: s.OTP.Period, Digits: s.OTP.Digits}
		if e.Period <= 0 {
			e.Period = 30
		}
		if e.Digits <= 0 {
			e.Digits = 6
		}
		if err != nil {
			e.Error = "条目解析失败"
		} else if code, err := totp(s, now); err != nil {
			e.Error = err.Error()
		} else {
			e.Code = code
			// 下一个时间步的动态码
			if next, err := totp(s, now.Add(time.Duration(e.Period)*time.Second)); err == nil {
				e.NextCode = next
			}
		}
		e.Remaining = int64(e.Period) - now.Unix()%int64(e.Period)
		entries = append(entries, e)
	}
	writeJSON(w, 200, map[string]any{"count": len(entries), "entries": entries})
}

func importHandler(w http.ResponseWriter, r *http.Request) {
	f, _, err := r.FormFile("file")
	if err != nil {
		fail(w, 400, "请选择 .2fas 文件")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	base, services, err := parse2fas(data)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	v, err := loadVault()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	seen := map[string]bool{}
	for _, raw := range v.Services {
		if s, err := decodeService(raw); err == nil {
			seen[dedupeKey(s)] = true
		}
	}
	added := 0
	for _, raw := range services {
		s, err := decodeService(raw)
		if err != nil {
			continue
		}
		if seen[dedupeKey(s)] {
			continue
		}
		seen[dedupeKey(s)] = true
		v.Services = append(v.Services, raw)
		added++
	}
	for k, val := range base {
		if _, ok := v.Base[k]; !ok {
			v.Base[k] = val
		}
	}
	if err := v.save(); err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"imported": added, "total": len(v.Services)})
}

func exportHandler(w http.ResponseWriter, r *http.Request) {
	v, err := loadVault()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	doc := make(map[string]json.RawMessage, len(v.Base)+1)
	for k, val := range v.Base {
		doc[k] = val
	}
	services, err := json.Marshal(v.Services)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	doc["services"] = services
	if _, ok := doc["schemaVersion"]; !ok {
		doc["schemaVersion"] = json.RawMessage(strconv.Itoa(1))
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="totpvault-backup.2fas"`)
	_, _ = w.Write(append(data, '\n'))
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/codes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			fail(w, 405, "method not allowed")
			return
		}
		codesHandler(w, r)
	})
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, 405, "method not allowed")
			return
		}
		importHandler(w, r)
	})
	mux.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			fail(w, 405, "method not allowed")
			return
		}
		exportHandler(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		b, _ := page.ReadFile("index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})

	port := os.Getenv("TRIM_SERVICE_PORT")
	if port == "" {
		port = "8320"
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	log.Printf("TOTP 备份箱已启动，端口 %s，数据目录 %s", port, dataDir)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}