/* NOCTUA 纯前端零后端 B2B 交互式工具引擎（纯原生 ES6，0 innerHTML，0 外部请求，0 PII 上传） */

(function () {
  "use strict";

  // 安全读取页面内嵌的只读 JSON 配置块（构建期由 Python 注入真实基准与端点元数据）
  function readEmbeddedJson(id) {
    const el = document.getElementById(id);
    if (!el) return null;
    try {
      return JSON.parse(el.textContent || "{}");
    } catch (_err) {
      return null;
    }
  }

  // 纯安全文本节点渲染辅助函数：创建带样式类与文本的元素，绝不触碰 innerHTML
  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  // 渲染诊断提示条（status: ok | warn | err | info），全程使用 textContent 防止任何 XSS
  function renderStatusList(container, items) {
    if (!container) return;
    const frag = document.createDocumentFragment();
    items.forEach((item) => {
      const row = makeEl("div", "tool-check-item status-" + item.level);
      const pill = makeEl("span", "tool-check-pill", item.badge);
      const body = makeEl("span", "tool-check-text", item.text);
      row.appendChild(pill);
      row.appendChild(body);
      frag.appendChild(row);
    });
    container.replaceChildren(frag);
  }

  // 规范化千分位美元格式化
  function fmtUsd(amount) {
    const n = Math.max(0, Math.round(Number(amount) || 0));
    return "$" + n.toLocaleString("en-US");
  }

  // 严格清洗用户输入中的控制字符与换行符，防止配置/记录注入
  function sanitizeSingleLine(raw, maxLen) {
    return String(raw || "")
      .replace(/[\r\n\t\x00-\x1f\x7f]/g, " ")
      .trim()
      .slice(0, maxLen || 160);
  }

  // 严格校验域名格式（RFC 1035/1123 子集，拒绝 IP、协议头、路径与非法字符）
  function validateDomain(raw) {
    const cleaned = sanitizeSingleLine(raw, 253).toLowerCase().replace(/\.+$/, "");
    if (!cleaned) return { valid: false, value: "", reason: "Domain is empty." };
    if (/^https?:\/\//i.test(cleaned) || cleaned.includes("/") || cleaned.includes("@") || cleaned.includes(" ")) {
      return { valid: false, value: cleaned, reason: "Enter a bare domain only (e.g., example.com — no https:// or paths)." };
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) || cleaned.includes(":")) {
      return { valid: false, value: cleaned, reason: "IP addresses are not valid DNS policy domains." };
    }
    const labels = cleaned.split(".");
    if (labels.length < 2) {
      return { valid: false, value: cleaned, reason: "Domain must contain at least one dot (e.g., example.com)." };
    }
    const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
    for (let i = 0; i < labels.length; i += 1) {
      if (!labelRe.test(labels[i])) {
        return { valid: false, value: cleaned, reason: "Invalid DNS label characters detected; use letters, digits, and hyphens only." };
      }
    }
    if (!/^[a-z]{2,24}$/.test(labels[labels.length - 1])) {
      return { valid: false, value: cleaned, reason: "Top-level domain must be 2–24 ASCII letters." };
    }
    return { valid: true, value: cleaned, reason: "" };
  }

  // 校验邮箱格式（用于 DMARC rua/ruf）
  function validateEmail(raw) {
    const cleaned = sanitizeSingleLine(raw, 180).toLowerCase();
    if (!cleaned) return { valid: false, value: "" };
    const ok = /^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,180}\.[a-z]{2,24}$/.test(cleaned);
    return { valid: ok, value: cleaned };
  }

  // 校验 HTTPS URL（用于 BIMI 图标 / CSP 上报端点）
  function validateHttpsUrl(raw) {
    const cleaned = sanitizeSingleLine(raw, 300);
    if (!cleaned) return { valid: false, value: "" };
    try {
      const u = new URL(cleaned);
      if (u.protocol !== "https:") return { valid: false, value: cleaned };
      if (!u.hostname || !u.hostname.includes(".")) return { valid: false, value: cleaned };
      return { valid: true, value: u.toString() };
    } catch (_err) {
      return { valid: false, value: cleaned };
    }
  }

  // ============================================================================
  // 工具 1：NOCTUA MCP One-Click Config Generator
  // ============================================================================
  function initMcpConfigGenerator() {
    const root = document.getElementById("tool-mcp-config");
    if (!root) return;
    const cfg = readEmbeddedJson("noctua-mcp-tool-data");
    if (!cfg || !Array.isArray(cfg.servers)) return;

    const serverMap = new Map();
    cfg.servers.forEach((s) => serverMap.set(s.id, s));

    const checkboxes = Array.from(root.querySelectorAll('input[type="checkbox"][data-mcp-server]'));
    const scopeSelect = document.getElementById("mcp-claude-scope");
    const editorSelect = document.getElementById("mcp-editor-format");
    const tokenModeSelect = document.getElementById("mcp-token-mode");
    const presetButtons = Array.from(root.querySelectorAll("[data-mcp-preset]"));

    const countEl = document.getElementById("mcp-selected-count");
    const toolsCountEl = document.getElementById("mcp-tools-count");
    const claudeOut = document.getElementById("mcp-out-claude-code");
    const ideOut = document.getElementById("mcp-out-cursor-vscode");
    const desktopOut = document.getElementById("mcp-out-claude-desktop");
    const statusBox = document.getElementById("mcp-status-list");
    const linksBox = document.getElementById("mcp-selected-links");

    function getTokenSnippet(mode) {
      if (mode === "env_shell") {
        return {
          cliHeader: "Authorization: Bearer ${APIFY_TOKEN}",
          jsonHeader: "Bearer ${env:APIFY_TOKEN}",
          desktopEnv: "<YOUR_APIFY_API_TOKEN>",
        };
      }
      return {
        cliHeader: "Authorization: Bearer <YOUR_APIFY_API_TOKEN>",
        jsonHeader: "Bearer <YOUR_APIFY_API_TOKEN>",
        desktopEnv: "<YOUR_APIFY_API_TOKEN>",
      };
    }

    function updateOutputs() {
      const selected = checkboxes
        .filter((cb) => cb.checked)
        .map((cb) => serverMap.get(cb.getAttribute("data-mcp-server")))
        .filter(Boolean);

      const scope = scopeSelect ? scopeSelect.value : "user";
      const editorFmt = editorSelect ? editorSelect.value : "cursor";
      const tokenMode = tokenModeSelect ? tokenModeSelect.value : "placeholder";
      const tok = getTokenSnippet(tokenMode);

      const totalTools = selected.reduce((acc, s) => acc + (Array.isArray(s.tools) ? s.tools.length : 0), 0);
      const rolloutSelected = selected.filter((s) => s.status === "rollout");
      const liveSelected = selected.filter((s) => s.status === "active");

      if (countEl) countEl.textContent = String(selected.length) + " / " + String(cfg.servers.length);
      if (toolsCountEl) toolsCountEl.textContent = String(totalTools) + " MCP tools";

      // 1. 生成 Claude Code CLI 命令
      if (claudeOut) {
        if (selected.length === 0) {
          claudeOut.textContent = "# Select at least one NOCTUA MCP server above to generate Claude Code commands.";
        } else {
          const lines = [
            "# Paste into your terminal (requires Claude Code CLI + Apify API token)",
          ];
          if (tokenMode === "env_shell") {
            lines.push('export APIFY_TOKEN="<YOUR_APIFY_API_TOKEN>"');
          }
          selected.forEach((s) => {
            const scopeArg = scope && scope !== "default" ? " --scope " + scope : "";
            lines.push(
              "claude mcp add --transport http" +
                scopeArg +
                " " +
                s.client_id +
                ' "' +
                s.endpoint_url +
                '" --header "' +
                tok.cliHeader +
                '"'
            );
          });
          claudeOut.textContent = lines.join("\n");
        }
      }

      // 2. 生成 Cursor / VS Code mcp.json（严格合法 JSON）
      if (ideOut) {
        const mapObj = {};
        selected.forEach((s) => {
          if (editorFmt === "vscode") {
            mapObj[s.client_id] = {
              type: "http",
              url: s.endpoint_url,
              headers: {
                Authorization: tok.jsonHeader,
              },
            };
          } else {
            mapObj[s.client_id] = {
              url: s.endpoint_url,
              headers: {
                Authorization: tok.jsonHeader,
              },
            };
          }
        });
        const rootPayload = editorFmt === "vscode" ? { servers: mapObj } : { mcpServers: mapObj };
        ideOut.textContent = JSON.stringify(rootPayload, null, 2);
      }

      // 3. 生成 Claude Desktop (uvx noctua-b2b-mcp) 完整合法 JSON 配置
      if (desktopOut) {
        const desktopPayload = {
          mcpServers: {
            "noctua-b2b-mcp": {
              command: "uvx",
              args: [
                "--from",
                "git+https://github.com/kkhomej33-netizen/noctua-b2b-mcp.git",
                "noctua-b2b-mcp",
              ],
              env: {
                APIFY_TOKEN: tok.desktopEnv,
              },
            },
          },
        };
        if (selected.length > 0) {
          desktopPayload.mcpServers["noctua-b2b-mcp"].env.NOCTUA_FOCUS_SERVERS = selected
            .map((s) => s.registry_slug)
            .join(",");
        }
        desktopOut.textContent = JSON.stringify(desktopPayload, null, 2);
      }

      // 4. 更新状态检查列表
      const checks = [];
      if (selected.length === 0) {
        checks.push({
          level: "warn",
          badge: "SELECT",
          text: "No remote MCP servers selected yet. Pick a preset or check one or more servers to populate commands.",
        });
      } else {
        checks.push({
          level: "ok",
          badge: "READY",
          text:
            liveSelected.length +
            " live Official MCP Registry remote endpoint(s) selected (" +
            totalTools +
            " tools total). Billing runs strictly via your own Apify Pay-Per-Event token.",
        });
      }
      if (rolloutSelected.length > 0) {
        checks.push({
          level: "info",
          badge: "ROLLOUT",
          text:
            "Includes " +
            rolloutSelected.map((s) => s.registry_slug).join(" & ") +
            " (native Standby /mcp rollout in progress; both Actors are already callable today via noctua-b2b-intelligence-mcp and uvx noctua-b2b-mcp).",
        });
      }
      checks.push({
        level: "ok",
        badge: "ZERO PII",
        text: "100% browser-local generator: no API tokens are sent over the network or saved to storage.",
      });
      renderStatusList(statusBox, checks);

      // 5. 渲染已选服务的文档与商店直达胶囊链接（纯 createElement，0 innerHTML）
      if (linksBox) {
        const frag = document.createDocumentFragment();
        selected.forEach((s) => {
          const a = document.createElement("a");
          a.className = "btn btn-ghost";
          a.href = s.docs_href;
          a.textContent = s.short_title + " Docs →";
          frag.appendChild(a);
        });
        if (selected.length === 0) {
          frag.appendChild(makeEl("span", "mono", "Select servers above to display quick documentation links."));
        }
        linksBox.replaceChildren(frag);
      }

      // 更新卡片选中视觉高亮状态
      checkboxes.forEach((cb) => {
        const card = cb.closest(".tool-option-card");
        if (card) card.classList.toggle("selected", cb.checked);
      });
    }

    checkboxes.forEach((cb) => cb.addEventListener("change", updateOutputs));
    if (scopeSelect) scopeSelect.addEventListener("change", updateOutputs);
    if (editorSelect) editorSelect.addEventListener("change", updateOutputs);
    if (tokenModeSelect) tokenModeSelect.addEventListener("change", updateOutputs);

    presetButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.getAttribute("data-mcp-preset");
        presetButtons.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        checkboxes.forEach((cb) => {
          const id = cb.getAttribute("data-mcp-server");
          const srv = serverMap.get(id);
          if (!srv) return;
          if (preset === "all_live") {
            cb.checked = srv.status === "active";
          } else if (preset === "all_10") {
            cb.checked = true;
          } else if (preset === "growth_ads") {
            cb.checked = [
              "google-ads-transparency-mcp",
              "ecommerce-store-leads-mcp",
              "youtube-channel-comments-mcp",
              "app-store-reviews-mcp",
              "marketplace-app-reviews-mcp",
            ].includes(id);
          } else if (preset === "hiring_gtm") {
            cb.checked = [
              "unified-ats-jobs-mcp",
              "workday-jobs-mcp",
              "noctua-b2b-intelligence-mcp",
              "sec-edgar-funding-mcp",
              "yc-startup-leads-mcp",
            ].includes(id);
          } else if (preset === "clear") {
            cb.checked = false;
          }
        });
        updateOutputs();
      });
    });

    updateOutputs();
  }

  // ============================================================================
  // 工具 2：Shopify & WooCommerce Ad-Spend Leakage ROI Calculator
  // ============================================================================
  function initAdLeakRoiCalculator() {
    const root = document.getElementById("tool-ad-leak-roi");
    if (!root) return;
    const bench = readEmbeddedJson("noctua-adleak-tool-data");
    if (!bench) return;

    const spendInput = document.getElementById("roi-monthly-spend");
    const skuInput = document.getElementById("roi-landing-skus");
    const aovInput = document.getElementById("roi-aov-usd");
    const cohortSelect = document.getElementById("roi-cohort");
    const auditCadenceSelect = document.getElementById("roi-audit-cadence");
    const spendPresetBtns = Array.from(root.querySelectorAll("[data-spend-preset]"));

    const outMonthlyRange = document.getElementById("roi-out-monthly-range");
    const outAnnualRange = document.getElementById("roi-out-annual-range");
    const outLostOrders = document.getElementById("roi-out-lost-orders");
    const outWastePct = document.getElementById("roi-out-waste-pct");
    const outTier1Val = document.getElementById("roi-bucket-tier1-val");
    const outOosVal = document.getElementById("roi-bucket-oos-val");
    const outPixelVal = document.getElementById("roi-bucket-pixel-val");
    const barTier1 = document.getElementById("roi-bar-tier1");
    const barOos = document.getElementById("roi-bar-oos");
    const barPixel = document.getElementById("roi-bar-pixel");
    const summaryPre = document.getElementById("roi-summary-output");
    const statusBox = document.getElementById("roi-status-list");

    function getCohortParams(key) {
      if (key === "woo_high_maturity") {
        return {
          label: "High-Maturity Multi-Pixel Store (N=3,000 study · n=375 cohort)",
          tier1Pct: Number(bench.woo_high_tier1_pct),
          oosPct: Number(bench.woo_high_oos_pct),
          pixelPct: Number(bench.woo_high_pixel_pct),
          note: "High-maturity stores show the highest verified pixel/tag conflict rate (" + bench.woo_high_pixel_pct.toFixed(2) + "%) due to stacked Meta/GA4/TikTok tags.",
        };
      }
      if (key === "shopify_dtc") {
        return {
          label: "Shopify / DTC Store Model (using N=3,000 unbiased Tier 1 & High-Maturity pixel benchmarks)",
          tier1Pct: Number(bench.woo_unbiased_tier1_pct),
          oosPct: Number(bench.woo_unbiased_oos_pct),
          pixelPct: Number(bench.woo_high_pixel_pct),
          note: "In the N=3,000 study, Shopify shared Cloudflare edge triggered 429 rate-limits on " + bench.shopify_waf_pct.toFixed(2) + "% of single-IP audits, so client-side ROI modeling anchors on our unbiased 20.81% Tier 1, 17.18% Top-5 OOS, and 16.28% high-maturity pixel benchmarks. Run shopify-ad-leak-watchdog inside your own Google Ads account to inspect your live URLs directly.",
        };
      }
      return {
        label: "Unbiased Self-Hosted WooCommerce Benchmark (N=1,000 · n=937 evaluable)",
        tier1Pct: Number(bench.woo_unbiased_tier1_pct),
        oosPct: Number(bench.woo_unbiased_oos_pct),
        pixelPct: Number(bench.woo_unbiased_pixel_pct),
        note: "Anchored directly to our zero-WAF-distortion WooCommerce cohort: " + bench.woo_unbiased_tier1_pct.toFixed(2) + "% Tier 1 critical leak, " + bench.woo_unbiased_oos_pct.toFixed(2) + "% Top-5 OOS, and " + bench.woo_unbiased_pixel_pct.toFixed(2) + "% verified pixel conflicts.",
      };
    }

    function recalc() {
      const monthlySpend = Math.min(50000000, Math.max(0, Number(spendInput ? spendInput.value : 30000) || 0));
      const landingSkus = Math.min(500000, Math.max(1, Number(skuInput ? skuInput.value : 120) || 1));
      const aovUsd = Math.min(100000, Math.max(1, Number(aovInput ? aovInput.value : 85) || 1));
      const cohortKey = cohortSelect ? cohortSelect.value : "woo_unbiased";
      const cadenceKey = auditCadenceSelect ? auditCadenceSelect.value : "manual_weekly";

      const cohort = getCohortParams(cohortKey);

      // SKU / 落地页复杂度乘数：落地页越多，人工巡检漏掉缺货/404/像素冲突的敞口系数越高（温和收敛在 0.85x–1.35x）
      const skuComplexity = Math.min(1.35, Math.max(0.85, 0.85 + Math.log10(landingSkus) * 0.14));

      // 巡检滞后系数：仅月度人工抽查漏损窗口最大，周度次之，每小时自动 GAQL 监控可回收约 70–85% 暴露期
      const cadenceFactorMap = {
        manual_monthly: { mult: 1.25, label: "Manual monthly spot-check (~30d exposure lag)" },
        manual_weekly: { mult: 1.0, label: "Manual weekly review (~7d exposure lag)" },
        biweekly_agency: { mult: 1.12, label: "Agency bi-weekly report (~14d exposure lag)" },
        automated_hourly: { mult: 0.3, label: "Automated hourly watchdog (residual baseline only)" },
      };
      const cadence = cadenceFactorMap[cadenceKey] || cadenceFactorMap.manual_weekly;

      // 三项实证敞口对应的保守月度广告费浪费率（以 N=3,000 发生率为基准，乘以保守的受影响流量占比，绝不夸大）
      // 1. Tier 1 致命漏损（20.81% 发生率 × 保守 18% 受影响流量权重）
      const tier1RateMid = (cohort.tier1Pct / 100) * 0.18 * skuComplexity * cadence.mult;
      // 2. Top-5 主推缺货（17.18% 发生率 × 保守 16% 广告点击集中在头部 SKU 权重）
      const oosRateMid = (cohort.oosPct / 100) * 0.16 * skuComplexity * cadence.mult;
      // 3. 像素与归因冲突税（16.28% / 13.60% 发生率 × 保守 14% CPA 效率折损权重）
      const pixelRateMid = (cohort.pixelPct / 100) * 0.14 * Math.min(1.2, skuComplexity) * (cadenceKey === "automated_hourly" ? 0.5 : cadence.mult);

      const totalMidRate = Math.min(0.45, tier1RateMid + oosRateMid + pixelRateMid);
      const totalLowRate = totalMidRate * 0.65;
      const totalHighRate = Math.min(0.55, totalMidRate * 1.35);

      const monthlyLow = monthlySpend * totalLowRate;
      const monthlyMid = monthlySpend * totalMidRate;
      const monthlyHigh = monthlySpend * totalHighRate;

      const annualLow = monthlyLow * 12;
      const annualHigh = monthlyHigh * 12;

      const tier1Usd = monthlySpend * tier1RateMid;
      const oosUsd = monthlySpend * oosRateMid;
      const pixelUsd = monthlySpend * pixelRateMid;

      // 按行业中性基准 2.5x ROAS 折算受影响的月均订单机会（仅供运营量化参考）
      const estOrdersAtRisk = Math.round((monthlyMid * 2.5) / aovUsd);

      if (outMonthlyRange) outMonthlyRange.textContent = fmtUsd(monthlyLow) + " – " + fmtUsd(monthlyHigh);
      if (outAnnualRange) outAnnualRange.textContent = fmtUsd(annualLow) + " – " + fmtUsd(annualHigh);
      if (outLostOrders) outLostOrders.textContent = "~" + estOrdersAtRisk.toLocaleString("en-US") + " orders/mo";
      if (outWastePct) {
        outWastePct.textContent = (totalLowRate * 100).toFixed(1) + "% – " + (totalHighRate * 100).toFixed(1) + "% of spend";
      }

      const maxBucket = Math.max(tier1Usd, oosUsd, pixelUsd, 1);
      if (outTier1Val) outTier1Val.textContent = fmtUsd(tier1Usd) + "/mo (" + cohort.tier1Pct.toFixed(2) + "%)";
      if (outOosVal) outOosVal.textContent = fmtUsd(oosUsd) + "/mo (" + cohort.oosPct.toFixed(2) + "%)";
      if (outPixelVal) outPixelVal.textContent = fmtUsd(pixelUsd) + "/mo (" + cohort.pixelPct.toFixed(2) + "%)";

      if (barTier1) barTier1.style.width = Math.max(4, (tier1Usd / maxBucket) * 100).toFixed(1) + "%";
      if (barOos) barOos.style.width = Math.max(4, (oosUsd / maxBucket) * 100).toFixed(1) + "%";
      if (barPixel) barPixel.style.width = Math.max(4, (pixelUsd / maxBucket) * 100).toFixed(1) + "%";

      if (summaryPre) {
        const lines = [
          "NOCTUA Ad-Spend Leakage ROI Estimate (Anchored to N=3,000 Empirical Study)",
          "========================================================================",
          "Cohort Model        : " + cohort.label,
          "Monthly Ad Spend    : " + fmtUsd(monthlySpend) + " USD",
          "Active Landing SKUs : " + landingSkus.toLocaleString("en-US") + " | AOV: " + fmtUsd(aovUsd),
          "Current QA Cadence  : " + cadence.label,
          "------------------------------------------------------------------------",
          "Recoverable Spend   : " + fmtUsd(monthlyLow) + " - " + fmtUsd(monthlyHigh) + " / month (" + (totalLowRate * 100).toFixed(1) + "% - " + (totalHighRate * 100).toFixed(1) + "%)",
          "Annualized Stop-Loss: " + fmtUsd(annualLow) + " - " + fmtUsd(annualHigh) + " / year",
          "Modeled Midpoint Breakdown:",
          "  1. Tier 1 Critical Outage/Noindex (" + cohort.tier1Pct.toFixed(2) + "% incidence): " + fmtUsd(tier1Usd) + "/mo",
          "  2. Top-5 Featured SKU OOS Burn    (" + cohort.oosPct.toFixed(2) + "% incidence): " + fmtUsd(oosUsd) + "/mo",
          "  3. Pixel / Attribution Conflict   (" + cohort.pixelPct.toFixed(2) + "% incidence): " + fmtUsd(pixelUsd) + "/mo",
          "------------------------------------------------------------------------",
          "Next Step (Free MIT): https://github.com/kkhomej33-netizen/shopify-ad-leak-watchdog",
          "Full N=3,000 Study  : https://kkhomej33-netizen.github.io/noctua-open-index/studies/ad-spend-leakage-3000-stores.html",
        ];
        summaryPre.textContent = lines.join("\n");
      }

      const checks = [
        { level: "info", badge: "BENCHMARK", text: cohort.note },
        {
          level: monthlySpend === 0 ? "warn" : "ok",
          badge: monthlySpend === 0 ? "INPUT" : "ACTION",
          text:
            monthlySpend === 0
              ? "Enter a positive monthly ad spend above to compute recoverable stop-loss ranges."
              : "Deploying shopify-ad-leak-watchdog (free MIT 2027 GAQL Google Ads Script) runs hourly directly inside Google Ads with $0 server cost and stops OOS/404 click burn before weekly reviews.",
        },
      ];
      renderStatusList(statusBox, checks);
    }

    [spendInput, skuInput, aovInput, cohortSelect, auditCadenceSelect].forEach((el) => {
      if (!el) return;
      el.addEventListener("input", recalc);
      el.addEventListener("change", recalc);
    });

    spendPresetBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        const val = btn.getAttribute("data-spend-preset");
        if (spendInput && val) {
          spendInput.value = val;
          spendPresetBtns.forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          recalc();
        }
      });
    });

    recalc();
  }

  // ============================================================================
  // 工具 3：DMARC / SPF / BIMI Policy Generator & Syntax Checker
  // ============================================================================
  function initDmarcSpfGenerator() {
    const root = document.getElementById("tool-dmarc-spf");
    if (!root) return;
    const cfg = readEmbeddedJson("noctua-dmarc-tool-data");
    if (!cfg || !Array.isArray(cfg.spf_providers)) return;

    const providerMap = new Map();
    cfg.spf_providers.forEach((p) => providerMap.set(p.id, p));

    const domainInput = document.getElementById("dmarc-domain");
    const policySelect = document.getElementById("dmarc-policy");
    const subPolicySelect = document.getElementById("dmarc-subpolicy");
    const pctInput = document.getElementById("dmarc-pct");
    const pctValLabel = document.getElementById("dmarc-pct-label");
    const adkimSelect = document.getElementById("dmarc-adkim");
    const aspfSelect = document.getElementById("dmarc-aspf");
    const ruaInput = document.getElementById("dmarc-rua");
    const spfQualifierSelect = document.getElementById("spf-qualifier");
    const spfCustomInput = document.getElementById("spf-custom-include");
    const spfCheckboxes = Array.from(root.querySelectorAll('input[type="checkbox"][data-spf-provider]'));
    const bimiEnableCb = document.getElementById("bimi-enable");
    const bimiLogoInput = document.getElementById("bimi-logo-url");
    const bimiVmcInput = document.getElementById("bimi-vmc-url");
    const checkerInput = document.getElementById("dns-checker-input");

    const outDmarcHost = document.getElementById("out-dmarc-host");
    const outDmarcRecord = document.getElementById("out-dmarc-record");
    const outSpfHost = document.getElementById("out-spf-host");
    const outSpfRecord = document.getElementById("out-spf-record");
    const outSpfLookups = document.getElementById("out-spf-lookups");
    const outBimiHost = document.getElementById("out-bimi-host");
    const outBimiRecord = document.getElementById("out-bimi-record");
    const outDeploySteps = document.getElementById("out-dns-deploy-steps");
    const statusBox = document.getElementById("dmarc-status-list");
    const checkerStatusBox = document.getElementById("dns-checker-status");

    // 校验用户粘贴的既有 DMARC 或 SPF TXT 记录
    function checkPastedRecord() {
      if (!checkerInput || !checkerStatusBox) return;
      const raw = sanitizeSingleLine(checkerInput.value, 600);
      if (!raw) {
        renderStatusList(checkerStatusBox, [
          {
            level: "info",
            badge: "SYNTAX",
            text: "Paste an existing DMARC (v=DMARC1; ...) or SPF (v=spf1 ...) TXT record to run instant client-side RFC 7489 / RFC 7208 validation.",
          },
        ]);
        return;
      }

      const findings = [];
      if (/^v=DMARC1\b/i.test(raw)) {
        const hasVFirst = raw.startsWith("v=DMARC1");
        if (!hasVFirst) {
          findings.push({ level: "err", badge: "RFC 7489", text: "DMARC version tag must be exact case 'v=DMARC1' at the start of the TXT record." });
        } else {
          findings.push({ level: "ok", badge: "DMARC", text: "Valid v=DMARC1 header tag detected." });
        }
        const pMatch = raw.match(/(?:^|;\s*)p=(none|quarantine|reject)(?:\s*;|$)/i);
        if (!pMatch) {
          findings.push({ level: "err", badge: "MISSING p=", text: "Missing or invalid required p= policy tag (must be none, quarantine, or reject)." });
        } else {
          const pVal = pMatch[1].toLowerCase();
          if (pVal === "none") {
            findings.push({ level: "warn", badge: "p=none", text: "Monitoring only (p=none) does NOT block spoofed BEC emails. Plan staged rollout to quarantine then reject." });
          } else {
            findings.push({ level: "ok", badge: "p=" + pVal, text: "Enforcement policy active (p=" + pVal + ")." });
          }
        }
        const ruaMatch = raw.match(/(?:^|;\s*)rua=([^;]+)/i);
        if (!ruaMatch) {
          findings.push({ level: "warn", badge: "NO RUA", text: "Missing rua= aggregate reporting URI — 35.95% of audited domains fly blind without DMARC telemetry." });
        } else if (!ruaMatch[1].toLowerCase().includes("mailto:")) {
          findings.push({ level: "err", badge: "BAD RUA", text: "rua= URI must use mailto: prefix (e.g., rua=mailto:dmarc@example.com)." });
        } else {
          findings.push({ level: "ok", badge: "RUA OK", text: "Aggregate reporting mailto: destination configured." });
        }
        const pctMatch = raw.match(/(?:^|;\s*)pct=(\d+)/i);
        if (pctMatch) {
          const pv = Number(pctMatch[1]);
          if (pv < 1 || pv > 100) {
            findings.push({ level: "err", badge: "BAD PCT", text: "pct= must be an integer between 1 and 100." });
          } else if (pv < 100) {
            findings.push({ level: "warn", badge: "pct=" + pv, text: "Partial enforcement (" + pv + "%). BIMI requires pct=100 with quarantine/reject." });
          }
        }
      } else if (/^v=spf1\b/i.test(raw)) {
        findings.push({ level: "ok", badge: "SPF", text: "Valid v=spf1 prefix detected." });
        const tokens = raw.split(/\s+/).filter(Boolean);
        let directLookups = 0;
        let hasAll = false;
        let allMech = "";
        tokens.forEach((tk) => {
          const low = tk.toLowerCase();
          if (/^(?:[+?~-])?(include:|a\b|a:|mx\b|mx:|ptr\b|ptr:|exists:|redirect=)/.test(low)) {
            directLookups += 1;
          }
          if (/^[+?~-]?all$/.test(low)) {
            hasAll = true;
            allMech = low;
          }
        });
        if (!hasAll) {
          findings.push({ level: "warn", badge: "NO ALL", text: "SPF record is missing an explicit terminal ~all or -all qualifier." });
        } else if (allMech === "+all" || allMech === "all") {
          findings.push({ level: "err", badge: "+all DANGER", text: "CRITICAL: +all authorizes the entire internet to send mail as your domain. Replace immediately with ~all or -all." });
        } else {
          findings.push({ level: "ok", badge: allMech, text: "Terminal qualifier " + allMech + " configured cleanly." });
        }
        if (directLookups > 10) {
          findings.push({ level: "err", badge: "PERMERROR", text: "Direct DNS mechanisms (" + directLookups + ") already exceed RFC 7208's hard 10-lookup limit (SPF PermError!)." });
        } else if (directLookups >= 8) {
          findings.push({ level: "warn", badge: directLookups + " LOOKUPS", text: "High direct mechanism count (" + directLookups + "/10 before nested includes) — approaching the RFC 7208 10-lookup cliff." });
        } else {
          findings.push({ level: "ok", badge: directLookups + " DIRECT", text: "Direct lookup mechanisms (" + directLookups + ") within safe margin; remember nested includes also count toward the 10-lookup RFC 7208 ceiling." });
        }
        if (raw.length > 255) {
          findings.push({ level: "warn", badge: ">255 CHARS", text: "Record length (" + raw.length + " chars) exceeds single DNS TXT string limit (255); split into quoted segments in DNS." });
        }
      } else {
        findings.push({
          level: "err",
          badge: "UNKNOWN",
          text: "Record must start with 'v=DMARC1' (DMARC) or 'v=spf1' (SPF). Check for typos or extra quotes.",
        });
      }
      renderStatusList(checkerStatusBox, findings);
    }

    function updateAll() {
      const domRes = validateDomain(domainInput ? domainInput.value : "example.com");
      const safeDom = domRes.valid ? domRes.value : "example.com";

      const pVal = policySelect ? policySelect.value : "quarantine";
      const spVal = subPolicySelect ? subPolicySelect.value : "inherit";
      const pctVal = Math.min(100, Math.max(1, parseInt(pctInput ? pctInput.value : "100", 10) || 100));
      const adkim = adkimSelect ? adkimSelect.value : "r";
      const aspf = aspfSelect ? aspfSelect.value : "r";
      const ruaRaw = ruaInput ? ruaInput.value : "";
      const ruaCheck = validateEmail(ruaRaw);
      const spfQual = spfQualifierSelect ? spfQualifierSelect.value : "~all";
      const customIncludeRaw = spfCustomInput ? spfCustomInput.value : "";
      const bimiEnabled = bimiEnableCb ? bimiEnableCb.checked : false;

      if (pctValLabel) pctValLabel.textContent = pctVal + "%";

      // 1. 构造 RFC 7489 合法 DMARC TXT 记录
      const dmarcTags = ["v=DMARC1", "p=" + pVal];
      if (spVal && spVal !== "inherit") {
        dmarcTags.push("sp=" + spVal);
      }
      if (pctVal < 100) {
        dmarcTags.push("pct=" + pctVal);
      }
      if (ruaCheck.valid) {
        dmarcTags.push("rua=mailto:" + ruaCheck.value);
      }
      dmarcTags.push("adkim=" + adkim);
      dmarcTags.push("aspf=" + aspf);
      dmarcTags.push("fo=1");
      const dmarcTxt = dmarcTags.join("; ") + ";";

      // 2. 构造 RFC 7208 合法 SPF TXT 记录并估算嵌套递归 DNS 查询次数
      const includes = [];
      let estLookups = 0;
      spfCheckboxes.forEach((cb) => {
        const card = cb.closest(".tool-option-card");
        if (card) card.classList.toggle("selected", cb.checked);
        if (cb.checked) {
          const prov = providerMap.get(cb.getAttribute("data-spf-provider"));
          if (prov) {
            includes.push("include:" + prov.include_domain);
            estLookups += Number(prov.est_lookups) || 1;
          }
        }
      });

      const customParts = sanitizeSingleLine(customIncludeRaw, 200)
        .split(/[\s,]+/)
        .map((s) => s.replace(/^include:/i, "").trim())
        .filter(Boolean);
      const invalidCustoms = [];
      customParts.forEach((part) => {
        const vr = validateDomain(part);
        if (vr.valid) {
          includes.push("include:" + vr.value);
          estLookups += 1;
        } else {
          invalidCustoms.push(part);
        }
      });

      const spfTokens = ["v=spf1"].concat(includes).concat([spfQual]);
      const spfTxt = spfTokens.join(" ");

      // 3. 构造可选 BIMI TXT 记录
      const logoCheck = validateHttpsUrl(bimiLogoInput ? bimiLogoInput.value : "");
      const vmcCheck = validateHttpsUrl(bimiVmcInput ? bimiVmcInput.value : "");
      let bimiTxt = "# Enable BIMI above to generate a default._bimi TXT record.";
      if (bimiEnabled) {
        const lVal = logoCheck.valid ? logoCheck.value : "https://" + safeDom + "/bimi-logo.svg";
        const aVal = vmcCheck.valid ? vmcCheck.value : "";
        bimiTxt = "v=BIMI1; l=" + lVal + "; a=" + aVal + ";";
      }

      if (outDmarcHost) outDmarcHost.textContent = "_dmarc." + safeDom + "  (TXT)";
      if (outDmarcRecord) outDmarcRecord.textContent = dmarcTxt;
      if (outSpfHost) outSpfHost.textContent = safeDom + "  (@ / TXT)";
      if (outSpfRecord) outSpfRecord.textContent = spfTxt;
      if (outSpfLookups) {
        outSpfLookups.textContent = "~" + estLookups + " / 10 RFC 7208 lookups";
        outSpfLookups.className =
          "badge " + (estLookups > 10 ? "badge-rose" : estLookups >= 8 ? "badge-amber" : "badge-emerald");
      }
      if (outBimiHost) outBimiHost.textContent = "default._bimi." + safeDom + "  (TXT)";
      if (outBimiRecord) outBimiRecord.textContent = bimiTxt;

      // 4. 生成分阶段 DNS 部署与 dig 验收步骤
      if (outDeploySteps) {
        const steps = [
          "# 1. Publish DNS TXT Records (TTL: 3600s)",
          "Host: " + safeDom + " | Type: TXT | Value: " + spfTxt,
          "Host: _dmarc." + safeDom + " | Type: TXT | Value: " + dmarcTxt,
        ];
        if (bimiEnabled) {
          steps.push("Host: default._bimi." + safeDom + " | Type: TXT | Value: " + bimiTxt);
        }
        steps.push(
          "",
          "# 2. Verify Live Propagation via dig (Cloudflare 1.1.1.1)",
          "dig +short TXT " + safeDom + " @1.1.1.1",
          "dig +short TXT _dmarc." + safeDom + " @1.1.1.1",
          "",
          "# 3. Recommended 3-Stage BEC Rollout Schedule",
          "  Week 1-2 : p=none + rua=mailto:... (inspect aggregate XML reports for forgotten senders)",
          "  Week 3-4 : p=quarantine; pct=25 -> pct=100 (route unauthenticated mail to spam)",
          "  Week 5+  : p=reject; pct=100 + schedule weekly bec-lookalike-mx-radar CI checks"
        );
        outDeploySteps.textContent = steps.join("\n");
      }

      // 5. 生成实时诊断报告
      const checks = [];
      if (!domRes.valid) {
        checks.push({ level: "err", badge: "DOMAIN", text: domRes.reason + " Showing RFC 2606 fallback 'example.com'." });
      } else {
        checks.push({ level: "ok", badge: "RFC 7489", text: "Valid DMARC syntax generated for _dmarc." + safeDom + "." });
      }

      if (pVal === "none") {
        checks.push({
          level: "warn",
          badge: "MONITOR ONLY",
          text: "p=none collects telemetry only and does not block spoofing. In our N=250 study, 78.33% of e-commerce domains remained stuck at missing/p=none.",
        });
      } else {
        checks.push({
          level: "ok",
          badge: "ENFORCED",
          text: "DMARC policy p=" + pVal + " at pct=" + pctVal + "% actively mitigates exact-domain spoofing.",
        });
      }

      if (!ruaRaw.trim()) {
        checks.push({ level: "warn", badge: "NO RUA", text: "Add a DMARC rua= email address so mailbox providers send daily aggregate authentication reports." });
      } else if (!ruaCheck.valid) {
        checks.push({ level: "err", badge: "BAD EMAIL", text: "Invalid RUA email format; omitted from generated record until corrected." });
      }

      if (estLookups > 10) {
        checks.push({
          level: "err",
          badge: "SPF CLIFF",
          text: "Estimated recursive SPF lookups (~" + estLookups + ") exceed RFC 7208's 10-lookup limit (triggers PermError!). Remove unused providers or use subdomain delegation.",
        });
      } else if (estLookups >= 8) {
        checks.push({
          level: "warn",
          badge: "SPF >=8",
          text: "Estimated recursive SPF lookups (~" + estLookups + "/10) are close to the RFC 7208 PermError cliff (17.90% of audited domains hit >=8).",
        });
      } else {
        checks.push({
          level: "ok",
          badge: "SPF SAFE",
          text: "Estimated recursive SPF lookup budget (~" + estLookups + "/10) is safely within RFC 7208 limits.",
        });
      }

      if (invalidCustoms.length > 0) {
        checks.push({ level: "err", badge: "CUSTOM SPF", text: "Ignored invalid custom include domain(s): " + invalidCustoms.join(", ") });
      }

      if (bimiEnabled) {
        if (pVal === "none" || pctVal < 100) {
          checks.push({
            level: "warn",
            badge: "BIMI BLOCKED",
            text: "BIMI requires DMARC p=quarantine or p=reject AND pct=100; mailbox providers ignore BIMI under p=none or partial pct.",
          });
        } else if (bimiLogoInput && bimiLogoInput.value.trim() && !logoCheck.valid) {
          checks.push({ level: "err", badge: "BIMI URL", text: "BIMI logo URL must be a valid HTTPS URL pointing to an SVG Tiny-PS file." });
        } else {
          checks.push({ level: "ok", badge: "BIMI READY", text: "DMARC enforcement meets BIMI prerequisites (p=" + pVal + ", pct=100)." });
        }
      }

      renderStatusList(statusBox, checks);
    }

    [
      domainInput,
      policySelect,
      subPolicySelect,
      pctInput,
      adkimSelect,
      aspfSelect,
      ruaInput,
      spfQualifierSelect,
      spfCustomInput,
      bimiEnableCb,
      bimiLogoInput,
      bimiVmcInput,
    ].forEach((el) => {
      if (!el) return;
      el.addEventListener("input", updateAll);
      el.addEventListener("change", updateAll);
    });
    spfCheckboxes.forEach((cb) => cb.addEventListener("change", updateAll));
    if (checkerInput) {
      checkerInput.addEventListener("input", checkPastedRecord);
    }

    updateAll();
    checkPastedRecord();
  }

  // ============================================================================
  // 工具 4：PCI DSS v4.0.1 Req 6.4.3 Checkout CSP & SRI Policy Builder
  // ============================================================================
  function initPciCspBuilder() {
    const root = document.getElementById("tool-pci-csp");
    if (!root) return;
    const cfg = readEmbeddedJson("noctua-pci-tool-data");
    if (!cfg || !Array.isArray(cfg.gateways)) return;

    const gwMap = new Map();
    cfg.gateways.forEach((g) => gwMap.set(g.id, g));

    const gwCheckboxes = Array.from(root.querySelectorAll('input[type="checkbox"][data-pci-gateway]'));
    const modeSelect = document.getElementById("pci-csp-mode");
    const serverFmtSelect = document.getElementById("pci-server-format");
    const reportUrlInput = document.getElementById("pci-report-url");
    const nonceCb = document.getElementById("pci-opt-nonce");
    const frameAncestorsCb = document.getElementById("pci-opt-frame-ancestors");
    const upgradeHttpsCb = document.getElementById("pci-opt-upgrade-https");
    const trustedTypesCb = document.getElementById("pci-opt-trusted-types");

    const outHeaderName = document.getElementById("pci-out-header-name");
    const outCspBlock = document.getElementById("pci-out-csp-block");
    const outSriChecklist = document.getElementById("pci-out-sri-checklist");
    const outOriginCount = document.getElementById("pci-out-origin-count");
    const outPostureBadge = document.getElementById("pci-out-posture-badge");
    const statusBox = document.getElementById("pci-status-list");

    function dedupList(arr) {
      const seen = new Set();
      const out = [];
      arr.forEach((v) => {
        if (!seen.has(v)) {
          seen.add(v);
          out.push(v);
        }
      });
      return out;
    }

    function updateCsp() {
      const selectedGws = gwCheckboxes
        .filter((cb) => cb.checked)
        .map((cb) => gwMap.get(cb.getAttribute("data-pci-gateway")))
        .filter(Boolean);

      gwCheckboxes.forEach((cb) => {
        const card = cb.closest(".tool-option-card");
        if (card) card.classList.toggle("selected", cb.checked);
      });

      const mode = modeSelect ? modeSelect.value : "report-only";
      const srvFmt = serverFmtSelect ? serverFmtSelect.value : "raw";
      const useNonce = nonceCb ? nonceCb.checked : true;
      const lockFrames = frameAncestorsCb ? frameAncestorsCb.checked : true;
      const upgradeHttps = upgradeHttpsCb ? upgradeHttpsCb.checked : true;
      const trustedTypes = trustedTypesCb ? trustedTypesCb.checked : false;
      const reportRaw = reportUrlInput ? reportUrlInput.value.trim() : "";
      const reportCheck = validateHttpsUrl(reportRaw);

      const scriptSrc = ["'self'"];
      if (useNonce) scriptSrc.push("'nonce-{{CSP_NONCE}}'");
      const frameSrc = ["'self'"];
      const connectSrc = ["'self'"];
      const imgSrc = ["'self'", "data:"];
      const styleSrc = ["'self'"];

      selectedGws.forEach((g) => {
        (g.script_src || []).forEach((h) => scriptSrc.push(h));
        (g.frame_src || []).forEach((h) => frameSrc.push(h));
        (g.connect_src || []).forEach((h) => connectSrc.push(h));
        (g.img_src || []).forEach((h) => imgSrc.push(h));
        (g.style_src || []).forEach((h) => styleSrc.push(h));
      });

      const directives = [
        "default-src 'self'",
        "script-src " + dedupList(scriptSrc).join(" "),
        "frame-src " + dedupList(frameSrc).join(" "),
        "connect-src " + dedupList(connectSrc).join(" "),
        "img-src " + dedupList(imgSrc).join(" "),
        "style-src " + dedupList(styleSrc).join(" "),
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
      ];
      if (lockFrames) directives.push("frame-ancestors 'none'");
      if (upgradeHttps) directives.push("upgrade-insecure-requests");
      if (trustedTypes) directives.push("require-trusted-types-for 'script'");
      if (reportCheck.valid) {
        directives.push("report-uri " + reportCheck.value);
        directives.push("report-to pci-csp-endpoint");
      }

      const headerName = mode === "enforce" ? "Content-Security-Policy" : "Content-Security-Policy-Report-Only";
      const cspValue = directives.join("; ") + ";";

      // 按目标网关服务器格式渲染模板
      let formattedOutput = "";
      if (srvFmt === "nginx") {
        const lines = [
          "# Place inside your checkout location block (/checkout, /cart, /pay)",
          'add_header ' + headerName + ' "' + cspValue + '" always;',
          'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
          'add_header X-Content-Type-Options "nosniff" always;',
          'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        ];
        if (reportCheck.valid) {
          lines.unshift('add_header Reporting-Endpoints \'pci-csp-endpoint="' + reportCheck.value + '"\' always;');
        }
        formattedOutput = lines.join("\n");
      } else if (srvFmt === "cloudflare") {
        const lines = [
          "# Cloudflare Pages _headers or Worker response headers for /checkout*",
          "/checkout/*",
          "  " + headerName + ": " + cspValue,
          "  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
          "  X-Content-Type-Options: nosniff",
        ];
        if (reportCheck.valid) {
          lines.push('  Reporting-Endpoints: pci-csp-endpoint="' + reportCheck.value + '"');
        }
        formattedOutput = lines.join("\n");
      } else if (srvFmt === "apache") {
        const lines = [
          "# Apache .htaccess or <Location /checkout>",
          'Header always set ' + headerName + ' "' + cspValue + '"',
          'Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"',
          'Header always set X-Content-Type-Options "nosniff"',
        ];
        formattedOutput = lines.join("\n");
      } else {
        const lines = [headerName + ": " + cspValue];
        if (reportCheck.valid) {
          lines.push('Reporting-Endpoints: pci-csp-endpoint="' + reportCheck.value + '"');
        }
        formattedOutput = lines.join("\n");
      }

      // 统计允许的独立外部脚本源数量
      const externalScriptOrigins = dedupList(scriptSrc).filter((v) => v.startsWith("https://"));

      if (outHeaderName) outHeaderName.textContent = headerName + " (" + srvFmt.toUpperCase() + ")";
      if (outCspBlock) outCspBlock.textContent = formattedOutput;
      if (outOriginCount) outOriginCount.textContent = externalScriptOrigins.length + " script origin(s)";
      if (outPostureBadge) {
        if (mode === "enforce" && selectedGws.length > 0) {
          outPostureBadge.textContent = "PCI 6.4.3 Enforcing · Zero unsafe-inline";
          outPostureBadge.className = "badge badge-emerald";
        } else {
          outPostureBadge.textContent = "Stage 1 Report-Only Audit";
          outPostureBadge.className = "badge badge-amber";
        }
      }

      // 渲染针对已选网关的 PCI DSS v4.0.1 Req 6.4.3 & 11.6.1 SRI 检查清单
      if (outSriChecklist) {
        const sriLines = [
          "PCI DSS v4.0.1 Req 6.4.3 & 11.6.1 Checkout Script Authorization & SRI Checklist",
          "==============================================================================",
          "1. Script Inventory Authorization (Req 6.4.3):",
          "   - Selected Payment Gateways (" + selectedGws.length + "): " +
            (selectedGws.length ? selectedGws.map((g) => g.name).join(", ") : "None (first-party 'self' only)"),
          "   - Allowed External Script Origins (" + externalScriptOrigins.length + "): " +
            (externalScriptOrigins.length ? externalScriptOrigins.join(", ") : "None"),
          "   - Document written business justification for every allowed script origin in your PCI script inventory JSON.",
          "",
          "2. Subresource Integrity (SRI) Strategy by Script Type:",
        ];
        if (selectedGws.length === 0) {
          sriLines.push("   - Self-hosted checkout bundles: Pin exact SHA-384 integrity attributes on every static asset.");
        } else {
          selectedGws.forEach((g) => {
            sriLines.push("   - [" + g.name + "] " + g.sri_guidance);
          });
        }
        sriLines.push(
          "",
          "3. Generate SHA-384 SRI Hash for Pinned Static Scripts (CLI):",
          "   curl -sSL https://cdn.example.com/checkout-ui.min.js \\",
          "     | openssl dgst -sha384 -binary | openssl base64 -A",
          '   # Embed as: <script src="..." integrity="sha384-<HASH>" crossorigin="anonymous"></script>',
          "",
          "4. Automated Req 11.6.1 Change-Detection CI (Free MIT GitHub Action):",
          "   Run kkhomej33-netizen/pci-643-script-inventory-action against your checkout URLs to detect",
          "   unauthorized <script src> additions, inline SHA-384 drift, and HTTP security header regressions."
        );
        outSriChecklist.textContent = sriLines.join("\n");
      }

      // 实时安全诊断列表
      const checks = [];
      checks.push({
        level: "ok",
        badge: "STRICT CSP",
        text: "Zero 'unsafe-inline', zero 'unsafe-eval', and zero broad wildcard hostnames (*://*) emitted — directly addressing the 100.00% (80/80) pre-checkout CSP gap measured in our N=250 PCI study.",
      });
      if (mode === "report-only") {
        checks.push({
          level: "warn",
          badge: "STAGE 1",
          text: "Content-Security-Policy-Report-Only logs violations without breaking checkout. Monitor reports for 7–14 days, then switch to enforcing Content-Security-Policy.",
        });
      } else {
        checks.push({
          level: "ok",
          badge: "ENFORCING",
          text: "Blocking mode enabled (Content-Security-Policy). Test complete card + wallet checkout flows in staging before deploying to production.",
        });
      }
      if (reportRaw && !reportCheck.valid) {
        checks.push({
          level: "err",
          badge: "REPORT URL",
          text: "Reporting endpoint must be a valid HTTPS URL (e.g., https://csp-reports.example.com/pci-checkout); omitted until corrected.",
        });
      } else if (!reportRaw) {
        checks.push({
          level: "warn",
          badge: "NO TELEMETRY",
          text: "Add an HTTPS report-uri / Reporting-Endpoints collector to support PCI DSS Req 11.6.1 unauthorized modification alerting.",
        });
      }
      if (selectedGws.length === 0) {
        checks.push({
          level: "info",
          badge: "SELF-ONLY",
          text: "No third-party payment gateway selected — policy restricts scripts strictly to 'self'. Select your payment gateway(s) above if using hosted checkout fields.",
        });
      }
      renderStatusList(statusBox, checks);
    }

    gwCheckboxes.forEach((cb) => cb.addEventListener("change", updateCsp));
    [modeSelect, serverFmtSelect, reportUrlInput, nonceCb, frameAncestorsCb, upgradeHttpsCb, trustedTypesCb].forEach(
      (el) => {
        if (!el) return;
        el.addEventListener("input", updateCsp);
        el.addEventListener("change", updateCsp);
      }
    );

    updateCsp();
  }

  // 页面加载完成后按当前页 DOM 容器惰性初始化对应交互式工具
  initMcpConfigGenerator();
  initAdLeakRoiCalculator();
  initDmarcSpfGenerator();
  initPciCspBuilder();
})();
