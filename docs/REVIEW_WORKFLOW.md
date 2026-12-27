# SKey Pro PR 審查流程速查

本文件整理本專案在不同階段該使用哪個免費工具與觸發指令（不含 CodeRabbit 與需 14 天試用的 Qodo 託管版）。

## 階段對照表

| 階段 | 工具 | 觸發方式 | 主要用途 |
| :--- | :--- | :--- | :--- |
| **1. 寫完程式碼、Push 前（本機）** | PlatformIO 編譯 + `skey_check.py` | `pio run -e esp32s3-n16r8`、`python3 scripts/skey_check.py --selftest`（插板加 `--full --pin <PIN>`） | 0 warnings 編譯驗證、CBOR/AES-GCM 自檢、實機 USB/WebUSB/FIDO2 健檢 |
| **1. 寫完程式碼、Push 前（本機）** | `/ponytail-review`（選用快篩） | 在 Antigravity 直接輸入 `/ponytail-review` | 不跑完整資安紅隊時的快速 diff／關聯程式碼審查（邏輯、風險、過度設計） |
| **1. 寫完程式碼、Push 前（本機）** | **`/skey-pr-review` Skill**（已整合紅隊 + `ponytail-review`） | 輸入 `/skey-pr-review` 或「審 `<branch/PR>`」 | 平行執行：**空白上下文**唯讀紅隊（金鑰清零、原子寫入、CTAP2.1/BLE、`SKEY_HIL_TEST` 外洩）+ **`ponytail-review`** 關聯程式碼與精簡度檢查，並完整抓取 PR 三種留言管道（行內、`reviews`、一般留言如 Muse AI）去重整合 |
| **2. Push / 開 PR 後（GitHub 自動）** | `Security & PR Checks`（[security.yml](../.github/workflows/security.yml)） | Push 到 `main`/`feat/**` 或開 PR **自動執行** | 6 個平行 Job：Gitleaks + `SKEY_HIL_TEST` 阻斷 + Host C++ ASan/UBSan + Cppcheck/Clang-Tidy + Semgrep OSS（ERROR 阻斷）+ CodeQL（C++/Python/JS） |
| **2. 開 PR 後（外部異質 AI Bot）** | **Gemini Code Assist**（官方免費 GitHub App） | PR 留言 `/gemini review` 或 `/gemini summary`（會自動套用 `.gemini/styleguide.md`） | 獨立模型逐行審查＋PR 摘要 |
| **2. 開 PR 後（外部異質 AI Bot）** | **Codex Review** | PR 留言 `@codex review`（或 `@codex security review`） | 獨立模型深度邏輯與資安漏洞審查 |

## 審查回饋處理原則

1. **先驗證規範再改碼**：外部 Bot 偶爾會誤報（例如 CTAP2.1 §6.1 明確規定同 `(rpIdHash, userId)` 需覆寫舊 discoverable credential）。每項發現都先對照規格與實際程式碼判斷真偽，避免越修越壞。
2. **一次修完有效項目**：將同輪有效的 Codex / Gemini / Subagent 修正集中處理，補上回歸測試後再 push，避免零碎觸發多輪 CI。
3. **Merge 前硬性檢查清單**：
   - `Security & PR Checks` **6/6 全綠**
   - `git grep -n 'SKEY_HIL_TEST' -- ':!.github/workflows/security.yml' ':!.gemini/styleguide.md' ':!docs/REVIEW_WORKFLOW.md' ':!.agents/skills/skey-pr-review/SKILL.md'` **無任何輸出**
   - 本地 `local/hil-test` 測試分支**絕未 push**
   - 實體板最後已重燒乾淨正式版韌體

## 外部免費 App 安裝連結

- **Gemini Code Assist for GitHub（永久免費）**：<https://github.com/apps/gemini-code-assist>（安裝時授權範圍僅勾 `Zon0607/Skey`）
