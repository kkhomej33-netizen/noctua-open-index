/* NOCTUA 基准站前端交互脚本（纯原生 ES6，支持实时搜索、多维芯片筛选、列排序、移动端导航与一键复制引用） */

(function () {
  "use strict";

  // 1. 移动端导航抽屉开关
  const menuBtn = document.querySelector("[data-mobile-menu]");
  const mainNav = document.querySelector("[data-main-nav]");
  if (menuBtn && mainNav) {
    menuBtn.addEventListener("click", () => {
      const open = mainNav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
      menuBtn.textContent = open ? "Close" : "Menu";
    });
  }

  // 2. 一键复制引用 / llms.txt 文本按钮
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      const text = el.textContent || "";
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text.trim());
        } else {
          const ta = document.createElement("textarea");
          ta.value = text.trim();
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = orig;
        }, 1600);
      } catch (_err) {
        btn.textContent = "Copy failed";
      }
    });
  });

  // 3. 通用客户端交互数据表控制器（支持实时搜索 + 多组芯片过滤 + 点击表头数值/文本排序）
  function initInteractiveTable(wrapper) {
    const table = wrapper.querySelector("table.data-table");
    const tbody = table ? table.querySelector("tbody") : null;
    if (!table || !tbody) return;

    const rows = Array.from(tbody.querySelectorAll("tr"));
    const searchInput = wrapper.querySelector("[data-table-search]");
    const statusEl = wrapper.querySelector("[data-table-status]");
    const chipGroups = wrapper.querySelectorAll("[data-filter-group]");
    const headers = Array.from(table.querySelectorAll("th.sortable"));

    // 记录每个过滤组的当前激活值
    const activeFilters = {};
    chipGroups.forEach((group) => {
      const key = group.getAttribute("data-filter-group");
      const activeBtn = group.querySelector(".chip.active");
      activeFilters[key] = activeBtn ? activeBtn.getAttribute("data-filter-value") || "all" : "all";

      group.querySelectorAll(".chip").forEach((chip) => {
        chip.addEventListener("click", () => {
          group.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
          chip.classList.add("active");
          activeFilters[key] = chip.getAttribute("data-filter-value") || "all";
          applyFilter();
        });
      });
    });

    function applyFilter() {
      const q = (searchInput ? searchInput.value : "").trim().toLowerCase();
      let shown = 0;

      rows.forEach((tr) => {
        const searchBlob = (tr.getAttribute("data-search") || tr.textContent || "").toLowerCase();
        let match = !q || searchBlob.includes(q);

        if (match) {
          for (const [key, val] of Object.entries(activeFilters)) {
            if (!val || val === "all") continue;
            const attrVal = (tr.getAttribute("data-f-" + key) || "").toLowerCase();
            // 支持逗号分隔多标签或精确值匹配
            const tokens = attrVal.split(",").map((s) => s.trim());
            if (!tokens.includes(val.toLowerCase())) {
              match = false;
              break;
            }
          }
        }

        tr.style.display = match ? "" : "none";
        if (match) shown += 1;
      });

      if (statusEl) {
        statusEl.textContent = `Showing ${shown.toLocaleString()} of ${rows.length.toLocaleString()} rows`;
      }

      // 动态控制空状态提示行
      let emptyRow = tbody.querySelector("tr.js-empty-row");
      if (shown === 0) {
        if (!emptyRow) {
          emptyRow = document.createElement("tr");
          emptyRow.className = "js-empty-row";
          const td = document.createElement("td");
          td.colSpan = table.querySelectorAll("th").length || 1;
          td.className = "empty-state";
          td.textContent = "No matching records in current filter view. Clear filters or query the full live dataset on Apify.";
          emptyRow.appendChild(td);
          tbody.appendChild(emptyRow);
        }
        emptyRow.style.display = "";
      } else if (emptyRow) {
        emptyRow.style.display = "none";
      }
    }

    if (searchInput) {
      searchInput.addEventListener("input", applyFilter);
    }

    // 表头排序
    headers.forEach((th, idx) => {
      // 计算该 th 在整行表头中的实际列索引
      const allThs = Array.from(table.querySelectorAll("thead th"));
      const colIdx = allThs.indexOf(th);
      const sortType = th.getAttribute("data-sort-type") || "text";

      th.addEventListener("click", () => {
        const currentDesc = th.classList.contains("sort-desc");
        const nextDir = currentDesc ? "asc" : "desc";
        headers.forEach((h) => h.classList.remove("sort-asc", "sort-desc"));
        th.classList.add(nextDir === "asc" ? "sort-asc" : "sort-desc");

        rows.sort((a, b) => {
          const cellA = a.children[colIdx];
          const cellB = b.children[colIdx];
          const rawA = cellA ? (cellA.getAttribute("data-sort") ?? cellA.textContent ?? "").trim() : "";
          const rawB = cellB ? (cellB.getAttribute("data-sort") ?? cellB.textContent ?? "").trim() : "";

          if (sortType === "num") {
            const numA = parseFloat(rawA.replace(/[^0-9.-]/g, "")) || 0;
            const numB = parseFloat(rawB.replace(/[^0-9.-]/g, "")) || 0;
            return nextDir === "asc" ? numA - numB : numB - numA;
          }
          return nextDir === "asc"
            ? rawA.localeCompare(rawB, undefined, { numeric: true, sensitivity: "base" })
            : rawB.localeCompare(rawA, undefined, { numeric: true, sensitivity: "base" });
        });

        // 重新按新顺序挂载 DOM 行（保留 emptyRow 在末尾）
        const frag = document.createDocumentFragment();
        rows.forEach((r) => frag.appendChild(r));
        const emptyRow = tbody.querySelector("tr.js-empty-row");
        if (emptyRow) frag.appendChild(emptyRow);
        tbody.appendChild(frag);
      });
    });

    applyFilter();
  }

  document.querySelectorAll("[data-interactive-table]").forEach(initInteractiveTable);
})();
