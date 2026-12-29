# DevSpace Governance Chrome 擴充功能

在 Gemini Web (`https://gemini.google.com/*`) 上提供即時治理懸浮面板與 Chrome 側邊監控欄，支援暫停/恢復寫入、切換權限檔位、鎖定工作區、回覆互動選擇卡、審批操作與檢視最新預覽截圖。

## 安裝與配對步驟

1. **產生 Extension Token**
   - 開啟本機 DevSpace 控制台（預設 `http://127.0.0.1:7676/web/`）並登入。
   - 在控制台頁面產生一組 **Extension Bearer Token** 並複製。

2. **載入未封裝擴充功能**
   - 開啟 Chrome 瀏覽器並前往 `chrome://extensions`。
   - 開啟右上角的「**開發人員模式**」。
   - 點擊「**載入未封裝項目**」，選擇本專案中的 `chrome-extension/` 資料夾。

3. **完成連線配對**
   - 點擊瀏覽器工具列的 **DevSpace Governance** 圖示開啟設定彈窗。
   - 填入伺服器位址（本機 `http://127.0.0.1:7676` 或您的 HTTPS Funnel / Relay 網址）與剛剛複製的 Extension Token。
   - 點擊「**儲存並測試連線**」（若使用非本機網址，瀏覽器會彈出該網域的連線授權提示，請點選允許）。

4. **開始使用**
   - 前往 `https://gemini.google.com/`，右下角會顯示 DevSpace 懸浮狀態膠囊，點擊或按下 `Alt+Shift+D` 即可展開/收合治理面板。
   - 也可於工具列彈窗或懸浮面板點擊「**開啟側邊監控欄**」開啟完整側邊欄。
