# CodePDF ChatGPT Plugin (Apps SDK MCP Connector + Custom GPT Actions)

This folder provides a standalone Cloudflare Worker + OpenAPI + Apps SDK Widget package that exposes CodePDF inside **ChatGPT**:

- Generates customized PDF templates and runnable code across CodePDF's 23 libraries
- Encrypts each generated template with zero-knowledge AES-GCM (`CODEPDF1` + PBKDF2-SHA256)
- Uploads the encrypted payload to CodePDF `/api/share` and returns:
  - **Live PDF Preview URL** (`https://<your-domain>/share/<id>`)
  - **Decryption Password** (`Craft-XXXX-XXXX`)
  - **Follow-up prompts** asking whether to open the preview or share with teammates

---

## Option A: Deploy as a ChatGPT Apps SDK Connector (MCP + Widget)

1. Deploy the worker:
   ```bash
   cd chatgpt-plugin
   npm install
   npx wrangler deploy
   ```
   *(Optional: update `CODEPDF_BASE_URL` in `wrangler.toml` to your custom domain.)*
2. In ChatGPT (**Settings → Apps / Connectors → Developer Mode → Create App**), enter:
   - **MCP Server URL:** `https://<your-worker>.workers.dev/mcp` (or directly `https://<your-codepdf-domain>/api/mcp`)
3. ChatGPT automatically discovers `create_template`, `edit_template`, and `share_template`, renders `widget/codepdf-preview.html` (`ui://widget/codepdf-preview.html`), displays the code + JSON Schema + opt-in live preview link + password, and lets the user click **"Open Live PDF Preview ↗"** or **"Share with Others"**.

---

## Option B: Deploy as a Custom GPT (OpenAPI Actions)

1. In ChatGPT, click **Explore GPTs → Create → Configure**.
2. Paste the contents of [`gpt-instructions.md`](./gpt-instructions.md) into **Instructions**.
3. Under **Actions → Create new action**, import [`openapi.yaml`](./openapi.yaml).
   - Point `servers[0].url` either to your main Cloudflare Pages deployment (`https://codepdf.dev`, served natively by `functions/api/plugin/generate.ts`) or your deployed `chatgpt-plugin` Worker URL.
4. Test by asking:
   > *"Create a modern SaaS invoice PDF in Python ReportLab and give me a live preview link and password."*
