package main

import (
	"html/template"
	"net/http"
)

var formTemplate = template.Must(template.New("form").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>FRP 访问授权</title>
  <meta name="theme-color" content="#1d4ed8">
  <link rel="manifest" href="/pwa/manifest.webmanifest">
  <link rel="icon" href="/pwa/icon-192.png">
  <link rel="apple-touch-icon" href="/pwa/icon-192.png">
  <link rel="stylesheet" href="/pwa/page.css">
  <script defer src="/pwa/totp.js"></script>
  <script defer src="/pwa/page.js"></script>
</head>
<body>
<main>
  <h1>FRP 访问授权</h1>
  {{if .Offline}}
  <p class="description">当前处于离线模式。验证码仍可生成和复制。<a href="/">联网后重新打开授权页</a>。</p>
  {{else}}
  <p class="description">输入动态验证码，允许当前 IP 在 {{.Duration}} 内建立连接。</p>
  {{end}}
  <p id="status" class="status" role="status" aria-live="polite" aria-atomic="true" data-kind="{{.Kind}}"{{if not .Message}} hidden{{end}}>{{.Message}}</p>
  <form id="authorize" method="post" action="/knock">
    <label for="code">动态验证码</label>
    <input id="code" name="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="6 位动态验证码" required>
    <div class="actions">
      <button id="read-clipboard" class="secondary" type="button">读取剪贴板</button>
      <button id="submit-authorization" type="submit"{{if .Offline}} disabled{{end}}>授权当前 IP</button>
    </div>
  </form>
  <section id="local-otp" hidden>
    <div id="generated-otp" class="generated" hidden>
      <div>
        <span id="current-otp" class="otp"></span>
        <span id="otp-countdown" class="countdown"></span>
      </div>
      <button id="copy-otp" class="secondary" type="button" disabled>复制验证码</button>
    </div>
    <details id="otp-settings">
      <summary>本机 OTP 设置</summary>
      <p class="note">密钥和算法只保存在当前浏览器。请在自己的设备上保存。</p>
      <label for="otp-key">OTP Key（Base32）</label>
      <input id="otp-key" type="password" autocomplete="off" spellcheck="false" placeholder="输入或粘贴密钥">
      <label for="otp-algorithm">算法</label>
      <select id="otp-algorithm">
        <option value="SHA-512">SHA-512（FRP）</option>
        <option value="SHA-256">SHA-256</option>
        <option value="SHA-1">SHA-1</option>
      </select>
      <div class="actions">
        <button id="save-otp" type="button">保存到本机</button>
        <button id="clear-otp" class="secondary" type="button" disabled>清除本机设置</button>
      </div>
    </details>
    <p id="otp-status" class="status otp-status" role="status" hidden></p>
  </section>
  <button id="install-app" class="secondary install" type="button" hidden>安装到桌面</button>
</main>
</body>
</html>`))

const pageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

type formPage struct {
	Duration string
	Message  string
	Kind     string
	Offline  bool
}

func (s *Server) renderForm(w http.ResponseWriter, status int, message string) {
	kind := "success"
	if status >= http.StatusBadRequest {
		kind = "error"
	}
	writeForm(w, status, formPage{Duration: s.cfg.grantDuration.String(), Message: message, Kind: kind})
}

func writeForm(w http.ResponseWriter, status int, page formPage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pageCSP)
	w.WriteHeader(status)
	_ = formTemplate.Execute(w, page)
}
