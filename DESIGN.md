# DevSpace UI Design System (`DESIGN.md`)

## 核心美學原則
- **克制、留白、好讀**：以黑白灰中性色階作為畫布，把視覺焦點留給內容本體與關鍵操作，不使用漸層、毛玻璃、霓虹邊框、發光陰影或無意義左側飾條。
- **跟隨系統外觀**：使用 `<meta name="color-scheme" content="light dark">` 與 CSS `light-dark()`，預設跟隨作業系統淺色／深色模式，並在設定中提供三態覆寫（跟隨系統／淺色／深色）。
- **扁平單層與減法**：先靠留白分組，其次輕微底色，最後才用 1px 細分隔線；同一項資訊只呈現一次，不中英重複並排，不使用 emoji 或手繪複雜 SVG。

## 色彩規格（`light-dark(light, dark)`）
- 頁面背景 `--bg`：`light-dark(#F7F7F5, #111315)`
- 卡片表面 `--surface`：`light-dark(#FFFFFF, #181B1F)`
- 次要表面 `--surface-subtle`：`light-dark(#F1F2F0, #1F2329)`
- 邊框 `--border`：`light-dark(#E5E7E4, #2A2F37)`
- 強邊框 `--border-strong`：`light-dark(#D1D5D0, #3A414C)`
- 主文字 `--ink`：`light-dark(#16181A, #F2F4F7)`
- 次文字 `--ink-muted`：`light-dark(#5C636E, #9BA3AF)`
- 主強調色 `--accent`：`light-dark(#0F766E, #2DD4BF)`（按鈕填色與選中態，淺色底配白字、深色底配深字 `#082421`）
- 警示／待處理 `--warn`：`light-dark(#B45309, #F59E0B)`，淡底 `light-dark(#FEF3C7, #2B2111)`
- 危險／緊急暫停 `--danger`：`light-dark(#B91C1C, #F87171)`，淡底 `light-dark(#FEE2E2, #2E1517)`
- 成功／已連線 `--ok`：`light-dark(#15803D, #4ADE80)`，淡底 `light-dark(#DCFCE7, #13281B)`

## 字型與字級（全介面最多 4 級，最小不低於 12px）
- 字型：`system-ui, -apple-system, "Segoe UI", "Noto Sans TC", "Microsoft JhengHei", sans-serif`；等寬字：`ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`。
- `--fs-xs: 12px`（時間戳、狀態標籤、次要說明）
- `--fs-sm: 13px`（按鈕、分頁、輸入欄、程式碼片段）
- `--fs-md: 15px`（區塊標題、卡片主標題、正文）
- `--fs-lg: 18px`（頁首品牌字標、彈窗標題、登入標題）

## 同心圓角公式（`內圓角 = 外圓角 − 內邊距`）
- 外層容器／卡片：`12px`（`padding: 16px` → 內按鈕／輸入框 `6px`；`padding: 4px` 分段切換器 → 內項 `6px`）
- 獨立對話框 `<dialog>`：`14px`（`padding: 20px` → 內按鈕／輸入框 `6px`）
- 懸浮膠囊：`999px`

## 互動與動效
- 原生 `<dialog closedby="any">` 承載配對碼與擴充功能金鑰（附點擊背景關閉 fallback），減少常駐頁首噪音。
- 原生 `accent-color: var(--accent)` 統一核取方塊與單選框。
- 狀態切換限制在 `120ms` 內完成色彩／邊框過渡，禁止彈跳、漂浮、呼吸發光動畫。
