// TOTP 备份箱：只做 .2fas 备份的导入与导出，不生成验证码。
// 仅使用 Go 标准库，单文件，尽量简单。
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

//go:embed index.html
var page embed.FS

// ---------- .2fas 结构（只取需要的字段） ----------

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

type backup struct {
	Services          json.RawMessage `json:"services"`
	ServicesEncrypted json.RawMessage `json:"servicesEncrypted"`
}

func parseBackup(data []byte) ([]service, error) {
	var b backup
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("不是合法的 JSON：%v", err)
	}
	raw := strings.TrimSpace(string(b.Services))
	if raw == "" || raw == "null" {
		if enc := strings.TrimSpace(string(b.ServicesEncrypted)); enc != "" && enc != "null" {
			return nil, fmt.Errorf("这是加密备份（servicesEncrypted），本应用只支持未加密的 .2fas")
		}
		return nil, fmt.Errorf("文件里没有 services 字段，不是 2FAS 备份")
	}
	// 个别版本把 services 存成 JSON 字符串
	if strings.HasPrefix(raw, `"`) {
		var s string
		if err := json.Unmarshal(b.Services, &s); err != nil {
			return nil, err
		}
		b.Services = []byte(s)
	}
	var list []service
	if err := json.Unmarshal(b.Services, &list); err != nil {
		return nil, fmt.Errorf("services 解析失败：%v", err)
	}
	return list, nil
}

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

var safeName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

func cleanName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = safeName.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = "backup"
	}
	if !strings.HasSuffix(strings.ToLower(name), ".2fas") {
		name += ".2fas"
	}
	return name
}

func pathOf(name string) (string, error) {
	if name != cleanName(name) {
		return "", fmt.Errorf("文件名不合法")
	}
	return filepath.Join(dataDir, name), nil
}

type entry struct {
	Issuer string `json:"issuer"`
	Name   string `json:"name"`
	Secret string `json:"secret"`
	Type   string `json:"type"`
	Digits int    `json:"digits"`
	Period int    `json:"period"`
	Algo   string `json:"algorithm"`
}

type item struct {
	Name    string  `json:"name"`
	Size    int64   `json:"size"`
	ModTime string  `json:"mtime"`
	Count   int     `json:"count"`
	Entries []entry `json:"entries"`
	Error   string  `json:"error,omitempty"`
}

func describe(name string, info os.FileInfo) item {
	it := item{Name: name, Size: info.Size(), ModTime: info.ModTime().Format("2006-01-02 15:04:05")}
	data, err := os.ReadFile(filepath.Join(dataDir, name))
	if err != nil {
		it.Error = err.Error()
		return it
	}
	list, err := parseBackup(data)
	if err != nil {
		it.Error = err.Error()
		return it
	}
	for _, s := range list {
		it.Entries = append(it.Entries, entry{
			Issuer: s.OTP.Issuer, Name: firstNonEmpty(s.OTP.Account, s.OTP.Label, s.Name),
			Secret: s.Secret, Type: s.OTP.TokenType, Digits: s.OTP.Digits,
			Period: s.OTP.Period, Algo: s.OTP.Algorithm,
		})
	}
	it.Count = len(it.Entries)
	return it
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// ---------- 路由 ----------

func listHandler(w http.ResponseWriter, r *http.Request) {
	dir, err := os.ReadDir(dataDir)
	if err != nil && !os.IsNotExist(err) {
		fail(w, 500, err.Error())
		return
	}
	items := []item{}
	for _, d := range dir {
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".2fas") {
			continue
		}
		info, err := d.Info()
		if err != nil {
			continue
		}
		items = append(items, describe(d.Name(), info))
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	writeJSON(w, 200, items)
}

func importHandler(w http.ResponseWriter, r *http.Request) {
	f, hdr, err := r.FormFile("file")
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
	list, err := parseBackup(data)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		fail(w, 500, err.Error())
		return
	}
	name := cleanName(hdr.Filename)
	p := filepath.Join(dataDir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil { // 原样保存，导出即原文件
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"name": name, "count": len(list)})
}

func exportHandler(w http.ResponseWriter, r *http.Request) {
	p, err := pathOf(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	f, err := os.Open(p)
	if err != nil {
		fail(w, 404, "文件不存在")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(p)+"\"")
	_, _ = io.Copy(w, f)
}

func deleteHandler(w http.ResponseWriter, r *http.Request) {
	p, err := pathOf(r.URL.Query().Get("name"))
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := os.Remove(p); err != nil {
		fail(w, 404, "文件不存在")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/files", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			fail(w, 405, "method not allowed")
			return
		}
		listHandler(w, r)
	})
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, 405, "method not allowed")
			return
		}
		importHandler(w, r)
	})
	mux.HandleFunc("/api/export", exportHandler)
	mux.HandleFunc("/api/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, 405, "method not allowed")
			return
		}
		deleteHandler(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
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
