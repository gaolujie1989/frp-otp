package main

import (
	"html/template"
	"net/http"
)

var authorizationTemplate = template.Must(template.New("authorization").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>FRP 访问授权</title>
  <meta name="theme-color" content="#1d4ed8">
  <link rel="manifest" href="/pwa/manifest.webmanifest">
  <link rel="icon" href="/pwa/icon-192.png">
  <link rel="apple-touch-icon" href="/pwa/icon-192.png">
  <script src="/pwa/theme.js"></script>
  <link rel="stylesheet" href="/pwa/page.css">
  <script defer src="/pwa/totp.js"></script>
  <script defer src="/pwa/jsqr.min.js"></script>
  <script defer src="/pwa/qr-import.js"></script>
  <script defer src="/pwa/page.js"></script>
</head>
<body>
<main>
  <header class="page-header">
    <h1>FRP 访问授权</h1>
    <select id="theme-select" aria-label="外观" hidden>
      <option value="system">跟随系统</option>
      <option value="light">亮色模式</option>
      <option value="dark">暗色模式</option>
    </select>
  </header>
  {{if .Offline}}
  <p class="description">当前处于离线模式。验证码仍可生成和复制。<a href="/">联网后重新打开授权页</a>。</p>
  {{else}}
  <p class="description">输入动态验证码，允许当前 IP 在 {{.Duration}} 内建立连接。</p>
  {{end}}
  <p id="status" class="status" role="status" aria-live="polite" aria-atomic="true" hidden></p>
  <div id="authorize">
    <label for="code">动态验证码</label>
    <input id="code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" placeholder="6 位动态验证码" required>
    <div class="actions">
      <button id="read-clipboard" class="secondary" type="button">读取剪贴板</button>
      <button id="submit-authorization" type="button"{{if .Offline}} disabled{{end}}>授权当前 IP</button>
    </div>
  </div>
  <noscript><p>授权需要启用 JavaScript。</p></noscript>
  <section id="local-otp" data-server-algorithm="{{.Algorithm}}" hidden>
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
      <button id="scan-otp" class="secondary" type="button" hidden disabled>扫码添加</button>
      <label for="otp-key">OTP Key（Base32）</label>
      <input id="otp-key" type="password" autocomplete="off" spellcheck="false" placeholder="输入或粘贴密钥">
      <label for="otp-algorithm">算法</label>
      <select id="otp-algorithm">
        <option value="SHA-512">SHA-512</option>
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
<dialog id="otp-scanner" aria-labelledby="otp-scanner-title">
  <h2 id="otp-scanner-title">扫描 OTP 二维码</h2>
  <video id="otp-camera" autoplay playsinline muted hidden></video>
  <p id="scan-status" class="note" role="status"></p>
  <label for="otp-qr-image">从二维码图片导入</label>
  <input id="otp-qr-image" type="file" accept="image/*">
  <div class="actions">
    <button id="restart-scan" class="secondary" type="button" hidden>开启摄像头</button>
    <button id="close-scan" class="secondary" type="button" autofocus>关闭</button>
  </div>
</dialog>
</body>
</html>`))

const pageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; worker-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

type authorizationPage struct {
	Duration  string
	Algorithm string
	Offline   bool
}

func renderAuthorizationPage(w http.ResponseWriter, page authorizationPage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", pageCSP)
	_ = authorizationTemplate.Execute(w, page)
}
