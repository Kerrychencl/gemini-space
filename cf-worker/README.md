# Cloudflare Workers 永久通道中繼 (`cf-worker/`)

作為 Tailscale Funnel 的選用備援方案，透過 Cloudflare Workers + SQLite Durable Object (`TunnelHub`) 與 WebSocket Hibernation API，將公開 HTTPS 流量安全轉發至本機 `gemini-space` 伺服器。

OAuth 2.1、`/web/` 登入驗證與 CSRF 防護仍 100% 由本機 `gemini-space` 伺服器執行，中繼層僅負責加密通道轉發。

## 部署步驟

1. **安裝依賴並登入 Cloudflare**
   ```bash
   cd cf-worker
   npm install
   npx wrangler login
   ```

2. **設定中繼管理金鑰（至少 32 字元隨機字串）**
   ```bash
   npx wrangler secret put RELAY_ADMIN_TOKEN
   ```
   > 本機開發測試時，可複製 `.dev.vars.example` 為 `.dev.vars` 並填入測試金鑰，再執行 `npm run dev`。

3. **部署 Worker**
   ```bash
   npm run deploy
   ```
   部署完成後會取得專屬網址（例如 `https://gemini-space-relay.<your-subdomain>.workers.dev`）。

4. **驗證中繼狀態（需帶入 Bearer Token）**
   ```bash
   curl -H "Authorization: Bearer <RELAY_ADMIN_TOKEN>" \
     https://gemini-space-relay.<your-subdomain>.workers.dev/__relay/status
   ```

5. **在 `gemini-space` 的 `config.jsonc` 啟用 `cfTunnel`**
   ```jsonc
   {
     "cfTunnel": {
       "enabled": true,
       "relayBaseUrl": "https://gemini-space-relay.<your-subdomain>.workers.dev",
       "relayToken": "<與 RELAY_ADMIN_TOKEN 相同的金鑰>"
     }
   }
   ```
   重新啟動 `gemini-space` 後，本機端會自動透過 `wss://<relayBaseUrl>/__tunnel` 建立長連線並啟用心跳保活與斷線自動重連。
