(function () {
  "use strict";

  let currentLang = "en";
  let currentMode = "url";
  let currentReport = null;
  let currentBatch = null;
  let selectedFile = null;
  let previewObjectUrl = null;

  const I18N = {
    en: {
      pageTitle: "CyberShield Analyzer | Defensive Security Inspection Suite",
      brandTitle: "CyberShield",
      brandSub: "Offline Security Suite",
      navScanners: "SCANNERS",
      navWorkspace: "WORKSPACE",
      tabUrl: "URL & Phishing",
      tabPayload: "Payload & Injection",
      tabEmail: "Email Inspector",
      tabFile: "File & Image Scan",
      tabBatch: "Batch URL Scan",
      tabHistory: "Scan History",
      languageLabel: "Language",
      sidebarNote: "100% local static analysis. Files and URLs are never executed or sent externally.",
      offlineBadge: "100% Local Static Inspection — Offline Heuristic Mode",
      heroTitle: "CyberShield Defensive Security Analyzer",
      heroSubtitle:
        "Inspect suspicious URLs, web attack payloads, email headers, and uploaded files or images safely in memory with detailed exportable security reports.",
      statOutbound: "External Requests",
      statModules: "Inspection Modules",
      statExports: "Export Formats",
      section1Kicker: "SECTION 1 · INPUT & INSPECTION",
      section2Kicker: "SECTION 2 · SECURITY REPORT",
      sectionHistoryKicker: "WORKSPACE · SESSION LOG",
      presetsHeading: "Safe Test Samples (Click to run immediately):",
      noPresetsForMode: "Paste a list of URLs below or click 'Load Sample URLs' to test batch scanning.",
      labelUrl: "Target URL (never fetched or opened):",
      labelPayload: "Payload or Query Input (SQLi, XSS, Path Traversal, Command Injection, SSRF):",
      labelEmail: "Email Headers & Body (From / Reply-To / Authentication-Results):",
      labelFile: "Upload a File or Image (max 10 MB, analyzed safely in memory):",
      labelBatch: "URL List (one URL per line, max 50 URLs):",
      dropTitle: "Drag & drop a file or image here, or click to browse",
      dropSub: "Supports PNG, JPG, GIF, WEBP, SVG, PDF, DOCX, ZIP, scripts, and binaries up to 10 MB.",
      btnScanUrl: "Run URL Security Scan",
      btnScanPayload: "Analyze Payload",
      btnScanEmail: "Inspect Email & Links",
      btnScanFile: "Inspect File Security",
      btnScanBatch: "Scan URL Batch",
      btnFillBatch: "Load Sample URLs",
      btnClear: "Clear",
      reportSectionTitle: "Analysis Results & Recommendations",
      emptyTitle: "Ready for Inspection",
      emptyDesc:
        "Choose a scanner from the sidebar or click any safe test sample above to view the full security report here.",
      reportSubheading: "Detailed Scan Breakdown",
      btnExportHtml: "Export HTML",
      btnExportMd: "Export Markdown",
      btnExportJson: "Export JSON",
      btnPrint: "Print",
      findingsHeading: "Detected Findings & Remediation",
      historyTitle: "Recent Scan History",
      historyDesc: "Review any scan executed in this session or reopen its detailed report.",
      btnClearHistory: "Clear History",
      historyEmpty: "No scans recorded in this session yet.",
      viewReport: "View Report",
      findingsWord: "findings",
      cleanFindingMsg:
        "No obvious risk indicators were found during static inspection. Keep verifying official sources and enforcing strong security controls.",
      catPrefix: "Category: ",
      evPrefix: "Observed Evidence: ",
      expPrefix: "Security Analysis: ",
      remPrefix: "Recommended Remediation: ",
      batchHeading: "Batch URL Scan Results",
      batchTotal: "Total Scanned",
      batchAvg: "Average Risk",
      batchCritical: "Critical",
      batchHigh: "High",
      batchMedium: "Medium",
      batchSafeLow: "Safe / Low",
      colUrl: "URL",
      colScore: "Score",
      colLevel: "Severity",
      colFindings: "Findings",
      errSelectFile: "Please select or drop a file or image before running the scan.",
      errGeneric: "An error occurred while running the scan.",
      errExport: "Unable to export the report.",
      modeMeta: {
        url: {
          title: "URL & Phishing Analyzer",
          desc: "Detect phishing lookalikes, IDN homograph spoofing, open redirects, and embedded attack patterns without opening the URL.",
        },
        payload: {
          title: "Web Payload & Injection Analyzer",
          desc: "Inspect raw inputs or query strings for SQL Injection, XSS, Path Traversal, Command Injection, and SSRF signatures.",
        },
        email: {
          title: "Email Header & Spoofing Inspector",
          desc: "Audit SPF/DKIM/DMARC authentication headers, Reply-To mismatches, brand display spoofing, urgency cues, and embedded links.",
        },
        file: {
          title: "File & Image Security Scanner",
          desc: "Safely inspect magic bytes vs. extensions, polyglot payloads after image EOF, SVG XSS scripts, PDF/Office macros, EXIF leaks, and entropy.",
        },
        batch: {
          title: "Batch URL Scanner",
          desc: "Scan up to 50 URLs in a single pass with aggregate risk metrics and per-URL breakdown.",
        },
      },
    },
    ar: {
      pageTitle: "الدرع التحليلي | منصة الفحص الأمني الدفاعي",
      brandTitle: "الدرع التحليلي",
      brandSub: "منصة الفحص المحلي",
      navScanners: "أدوات الفحص",
      navWorkspace: "مساحة العمل",
      tabUrl: "فحص الروابط والتصيد",
      tabPayload: "فحص المدخلات والحقن",
      tabEmail: "فحص البريد الإلكتروني",
      tabFile: "فحص الملفات والصور",
      tabBatch: "فحص دفعي للروابط",
      tabHistory: "سجل الفحوصات",
      languageLabel: "اللغة",
      sidebarNote: "فحص ساكن محلي 100%. لا يتم فتح الروابط أو تنفيذ الملفات المرفوعة.",
      offlineBadge: "فحص ساكن محلي 100% — Offline Heuristic Mode",
      heroTitle: "الدرع التحليلي للفحص الأمني الدفاعي",
      heroSubtitle:
        "فحص الروابط المشبوهة، أنماط هجمات الويب، ترويسات البريد الإلكتروني، والملفات والصور المرفوعة بأمان داخل الذاكرة مع تقارير قابلة للتصدير.",
      statOutbound: "اتصالات خارجية",
      statModules: "وحدات فحص",
      statExports: "صيغ تصدير",
      section1Kicker: "القسم 1 · الإدخال والفحص",
      section2Kicker: "القسم 2 · التقرير الأمني",
      sectionHistoryKicker: "مساحة العمل · سجل الجلسة",
      presetsHeading: "حالات اختبار آمنة جاهزة (اضغط للتجربة الفورية):",
      noPresetsForMode: "أدخل قائمة روابط بالأسفل أو اضغط على «تعبئة أمثلة تجريبية» لاختبار الفحص الدفعي.",
      labelUrl: "الرابط المراد فحصه (لن يتم فتحه أو الاتصال به):",
      labelPayload: "نص الاستعلام أو المدخل (SQLi, XSS, Path Traversal, CMD, SSRF):",
      labelEmail: "ترويسات البريد ونص الرسالة (From / Reply-To / Authentication-Results):",
      labelFile: "ارفع ملفاً أو صورة للفحص الأمني (بحد أقصى 10 ميجابايت داخل الذاكرة):",
      labelBatch: "قائمة الروابط (رابط واحد في كل سطر، بحد أقصى 50 رابطاً):",
      dropTitle: "اسحب وأفلت الملف أو الصورة هنا، أو اضغط للاختيار",
      dropSub: "يدعم PNG و JPG و GIF و WEBP و SVG و PDF و DOCX و ZIP والسكربتات حتى 10 ميجابايت.",
      btnScanUrl: "بدء فحص الرابط",
      btnScanPayload: "تحليل المدخل أمنياً",
      btnScanEmail: "فحص البريد والروابط",
      btnScanFile: "فحص أمان الملف",
      btnScanBatch: "فحص القائمة دفعة واحدة",
      btnFillBatch: "تعبئة أمثلة تجريبية",
      btnClear: "مسح",
      reportSectionTitle: "نتائج التحليل والتوصيات الوقائية",
      emptyTitle: "جاهز للفحص",
      emptyDesc: "اختر أداة فحص من القائمة الجانبية أو اضغط على أي حالة اختبار جاهزة لعرض التقرير التفصيلي هنا.",
      reportSubheading: "تفاصيل الفحص الأمني",
      btnExportHtml: "تصدير HTML",
      btnExportMd: "تصدير Markdown",
      btnExportJson: "تصدير JSON",
      btnPrint: "طباعة",
      findingsHeading: "المؤشرات المكتشفة والتوصيات الوقائية",
      historyTitle: "سجل الفحوصات الأخيرة",
      historyDesc: "استعرض أي فحص تم في هذه الجلسة أو أعد فتح تقريره التفصيلي.",
      btnClearHistory: "مسح السجل",
      historyEmpty: "لا توجد فحوصات مسجلة بعد في هذه الجلسة.",
      viewReport: "عرض التقرير",
      findingsWord: "مؤشرات",
      cleanFindingMsg:
        "لم يتم العثور على مؤشرات خطورة ظاهرة في التحليل الساكن. استمر بالتحقق من المصدر الرسمي وتفعيل المصادقة متعددة العوامل.",
      catPrefix: "الفئة: ",
      evPrefix: "الدليل المرصود: ",
      expPrefix: "التحليل الأمني: ",
      remPrefix: "الوقاية الموصى بها: ",
      batchHeading: "نتائج الفحص الدفعي للروابط",
      batchTotal: "إجمالي الروابط",
      batchAvg: "متوسط الخطورة",
      batchCritical: "حرج",
      batchHigh: "مرتفع",
      batchMedium: "متوسط",
      batchSafeLow: "آمن / منخفض",
      colUrl: "الرابط",
      colScore: "الدرجة",
      colLevel: "التصنيف",
      colFindings: "المؤشرات",
      errSelectFile: "يرجى اختيار أو إفلات ملف أو صورة قبل بدء الفحص.",
      errGeneric: "حدث خطأ أثناء تنفيذ الفحص.",
      errExport: "تعذر تصدير التقرير.",
      modeMeta: {
        url: {
          title: "محلل الروابط والتصيد الاحتيالي",
          desc: "كشف انتحال العلامات التجارية، تشابه الأحرف (IDN Homograph)، إعادة التوجيه المفتوحة، وأنماط الحقن دون فتح الرابط.",
        },
        payload: {
          title: "محلل المدخلات وأنماط الهجمات",
          desc: "فحص المدخلات لاكتشاف مؤشرات SQL Injection و XSS و Path Traversal و Command Injection و SSRF.",
        },
        email: {
          title: "مدقق ترويسات ونص البريد الإلكتروني",
          desc: "تحليل SPF/DKIM/DMARC، اختلاف Reply-To، انتحال اسم العرض، لغة الاستعجال، والروابط المضمنة.",
        },
        file: {
          title: "فاحص أمان الملفات والصور",
          desc: "التحقق من تطابق توقيع البايتات مع الامتداد، الحمولة المخفية بعد نهاية الصورة، سكربتات SVG، ماكرو PDF/Office، وبيانات EXIF.",
        },
        batch: {
          title: "الفحص الدفعي لقائمة الروابط",
          desc: "فحص حتى 50 رابطاً في طلب واحد مع ملخص إحصائي وتقرير تفصيلي لكل رابط.",
        },
      },
    },
  };

  const navBtns = document.querySelectorAll(".nav-btn");
  const forms = document.querySelectorAll(".scan-form");
  const errorBanner = document.getElementById("error-banner");
  const scannerWorkspace = document.getElementById("scanner-workspace");
  const historyWorkspace = document.getElementById("history-workspace");
  const reportEmpty = document.getElementById("report-empty");
  const reportContent = document.getElementById("report-content");
  const batchSummary = document.getElementById("batch-summary");
  const historyList = document.getElementById("history-list");
  const historyCountBadge = document.getElementById("history-count-badge");

  const fileInput = document.getElementById("input-file");
  const dropZone = document.getElementById("file-drop-zone");
  const selectedFileCard = document.getElementById("selected-file-card");
  const safeImagePreview = document.getElementById("safe-image-preview");
  const selectedFileName = document.getElementById("selected-file-name");
  const selectedFileInfo = document.getElementById("selected-file-info");

  const SAFE_RASTER_MIMES = new Set([
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/bmp",
  ]);

  const SEV_COLORS = {
    safe: "#22c55e",
    low: "#38bdf8",
    medium: "#f59e0b",
    high: "#f97316",
    critical: "#ef4444",
  };

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function showError(message) {
    errorBanner.textContent = message;
    errorBanner.classList.remove("hidden");
  }

  function clearError() {
    errorBanner.textContent = "";
    errorBanner.classList.add("hidden");
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function renderModeHeader() {
    if (currentMode === "history") return;
    const meta = (I18N[currentLang].modeMeta || I18N.en.modeMeta)[currentMode];
    if (!meta) return;
    document.getElementById("active-scanner-title").textContent = meta.title;
    document.getElementById("active-scanner-desc").textContent = meta.desc;
  }

  function renderPresetsForMode() {
    const container = document.getElementById("presets-list");
    container.innerHTML = "";
    const presets = window.INITIAL_PRESETS || {};
    const matching = Object.entries(presets).filter(([, p]) => p.mode === currentMode);

    if (matching.length === 0) {
      container.appendChild(el("span", "muted", t("noPresetsForMode")));
      return;
    }

    matching.forEach(([key, preset]) => {
      const label = currentLang === "ar" ? preset.label_ar : preset.label_en;
      const desc = currentLang === "ar" ? preset.description_ar : preset.description_en;
      const btn = el("button", "preset-chip", label);
      btn.type = "button";
      btn.dataset.presetKey = key;
      btn.title = desc;
      btn.addEventListener("click", () => handlePresetClick(key, preset));
      container.appendChild(btn);
    });
  }

  function switchTab(mode) {
    currentMode = mode;
    navBtns.forEach((btn) => {
      const active = btn.dataset.tab === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });

    const isHistory = mode === "history";
    scannerWorkspace.classList.toggle("hidden", isHistory);
    historyWorkspace.classList.toggle("hidden", !isHistory);

    if (!isHistory) {
      forms.forEach((form) => {
        form.classList.toggle("active", form.dataset.mode === mode);
      });
      renderModeHeader();
      renderPresetsForMode();
    }
    clearError();
  }

  function setLanguage(lang) {
    currentLang = lang === "ar" ? "ar" : "en";
    document.documentElement.lang = currentLang;
    document.documentElement.dir = currentLang === "ar" ? "rtl" : "ltr";
    document.title = t("pageTitle");

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === currentLang);
    });

    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.dataset.i18n;
      if (I18N[currentLang][key]) {
        node.textContent = I18N[currentLang][key];
      }
    });

    renderModeHeader();
    renderPresetsForMode();

    if (currentBatch) {
      renderBatchResult(currentBatch, true);
    }
    if (currentReport) {
      renderReport(currentReport, Boolean(currentBatch));
    }
    refreshHistory();
  }

  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || t("errGeneric"));
    }
    return data;
  }

  function renderMetadata(metadata) {
    const container = document.getElementById("report-metadata");
    container.innerHTML = "";
    Object.entries(metadata || {}).forEach(([key, value]) => {
      const chip = el("div", "meta-chip");
      chip.appendChild(el("strong", "", key));
      const formatted = Array.isArray(value)
        ? value.length
          ? value.join(", ")
          : "none"
        : String(value);
      chip.appendChild(el("span", "", formatted));
      container.appendChild(chip);
    });
  }

  function renderFindings(findings) {
    const container = document.getElementById("findings-list");
    container.innerHTML = "";

    if (!findings || findings.length === 0) {
      container.appendChild(el("div", "remediation-box", t("cleanFindingMsg")));
      return;
    }

    const isAr = currentLang === "ar";
    findings.forEach((item) => {
      const card = el("article", `finding-card sev-${item.severity}`);
      const sevLabel = isAr ? item.severity_ar : item.severity_en || item.severity;
      const title = isAr ? item.title_ar : item.title_en || item.title_ar;
      const category = isAr ? item.category_ar : item.category_en || item.category;
      const explanation = isAr
        ? item.explanation_ar
        : item.explanation_en || item.explanation_ar;
      const remediation = isAr
        ? item.remediation_ar
        : item.remediation_en || item.remediation_ar;

      const top = el("div", "finding-top");
      top.appendChild(el("span", `severity-badge sev-bg-${item.severity}`, sevLabel));
      top.appendChild(el("strong", "", title));
      top.appendChild(el("span", "finding-rule", item.rule_id));
      card.appendChild(top);

      const catLine = el("div", "finding-meta");
      catLine.appendChild(el("strong", "", t("catPrefix")));
      catLine.appendChild(document.createTextNode(category));
      card.appendChild(catLine);

      const evLine = el("div", "finding-meta");
      evLine.appendChild(el("strong", "", t("evPrefix")));
      evLine.appendChild(el("span", "evidence-box", item.evidence));
      card.appendChild(evLine);

      const expLine = el("div", "finding-meta");
      expLine.appendChild(el("strong", "", t("expPrefix")));
      expLine.appendChild(document.createTextNode(explanation));
      card.appendChild(expLine);

      const remBox = el("div", "remediation-box");
      remBox.appendChild(el("strong", "", t("remPrefix")));
      remBox.appendChild(document.createTextNode(remediation));
      card.appendChild(remBox);

      container.appendChild(card);
    });
  }

  function renderReport(report, keepBatchVisible) {
    currentReport = report;
    if (!keepBatchVisible) {
      currentBatch = null;
      batchSummary.classList.add("hidden");
    }

    reportEmpty.classList.add("hidden");
    reportContent.classList.remove("hidden");

    const isAr = currentLang === "ar";
    document.getElementById("report-scan-id").textContent =
      `ID: ${report.scan_id} | ${String(report.scan_type || "").toUpperCase()}`;
    document.getElementById("report-target").textContent = report.target_preview;
    document.getElementById("report-score").textContent = String(report.risk_score);
    document.getElementById("report-findings-count").textContent =
      `${report.findings_count} ${t("findingsWord")}`;
    document.getElementById("report-summary").textContent = isAr
      ? report.summary_ar
      : report.summary_en || report.summary_ar;

    const levelBadge = document.getElementById("report-level-badge");
    levelBadge.className = `severity-badge sev-bg-${report.risk_level}`;
    levelBadge.textContent = isAr
      ? report.risk_level_ar
      : report.risk_level_en || report.risk_level;

    const progress = document.getElementById("report-progress-fill");
    progress.style.width = `${Math.max(4, report.risk_score)}%`;
    progress.style.background = SEV_COLORS[report.risk_level] || SEV_COLORS.safe;

    renderMetadata(report.metadata);
    renderFindings(report.findings);
  }

  function renderBatchResult(batch, skipReportReset) {
    currentBatch = batch;
    reportEmpty.classList.add("hidden");
    batchSummary.classList.remove("hidden");
    batchSummary.innerHTML = "";

    batchSummary.appendChild(el("h3", "", t("batchHeading")));

    const kpis = el("div", "batch-kpis");
    const items = [
      [t("batchTotal"), batch.total_scanned],
      [t("batchAvg"), `${batch.average_risk_score}/100`],
      [t("batchCritical"), batch.level_counts.critical || 0],
      [t("batchHigh"), batch.level_counts.high || 0],
      [t("batchMedium"), batch.level_counts.medium || 0],
      [t("batchSafeLow"), (batch.level_counts.safe || 0) + (batch.level_counts.low || 0)],
    ];
    items.forEach(([label, val]) => {
      const card = el("div", "stat-card");
      card.appendChild(el("span", "stat-value", val));
      card.appendChild(el("span", "stat-label", label));
      kpis.appendChild(card);
    });
    batchSummary.appendChild(kpis);

    const isAr = currentLang === "ar";
    const table = el("table", "batch-table");
    const thead = el("thead");
    const headRow = el("tr");
    [t("colUrl"), t("colScore"), t("colLevel"), t("colFindings")].forEach((col) => {
      headRow.appendChild(el("th", "", col));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    batch.reports.forEach((rep) => {
      const row = el("tr");
      const urlCell = el("td", "history-target", rep.target_preview);
      urlCell.setAttribute("dir", "ltr");
      row.appendChild(urlCell);
      row.appendChild(el("td", "", `${rep.risk_score}/100`));

      const badgeCell = el("td");
      const levelLabel = isAr ? rep.risk_level_ar : rep.risk_level_en || rep.risk_level;
      badgeCell.appendChild(el("span", `severity-badge sev-bg-${rep.risk_level}`, levelLabel));
      row.appendChild(badgeCell);

      row.appendChild(el("td", "", `${rep.findings_count}`));
      row.addEventListener("click", () => renderReport(rep, true));
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    batchSummary.appendChild(table);

    if (!skipReportReset && batch.reports.length > 0) {
      renderReport(batch.reports[0], true);
    }
  }

  async function refreshHistory() {
    try {
      const res = await fetch("/api/history");
      const data = await res.json();
      const items = data.items || [];
      historyCountBadge.textContent = String(items.length);
      historyList.innerHTML = "";
      if (items.length === 0) {
        historyList.appendChild(el("p", "muted", t("historyEmpty")));
        return;
      }

      const isAr = currentLang === "ar";
      items.slice(0, 30).forEach((item) => {
        const row = el("div", "history-item");
        const left = el("div");
        const levelLabel = isAr ? item.risk_level_ar : item.risk_level_en || item.risk_level;
        left.appendChild(
          el("span", `severity-badge sev-bg-${item.risk_level}`, `${levelLabel} (${item.risk_score})`)
        );
        left.appendChild(document.createTextNode(" "));
        left.appendChild(el("span", "finding-rule", item.scan_type));
        left.appendChild(document.createTextNode(" "));
        const targetSpan = el("span", "history-target", item.target_preview);
        targetSpan.setAttribute("dir", "ltr");
        left.appendChild(targetSpan);

        const right = el("div", "form-actions");
        const viewBtn = el("button", "btn btn-secondary", t("viewReport"));
        viewBtn.type = "button";
        viewBtn.addEventListener("click", () => {
          const targetTab = ["url", "payload", "email", "file"].includes(item.scan_type)
            ? item.scan_type
            : "url";
          switchTab(targetTab);
          renderReport(item, false);
        });
        right.appendChild(viewBtn);

        row.appendChild(left);
        row.appendChild(right);
        historyList.appendChild(row);
      });
    } catch (_err) {
      // Non-fatal UI refresh failure
    }
  }

  function clearSelectedFile() {
    selectedFile = null;
    fileInput.value = "";
    selectedFileCard.classList.add("hidden");
    safeImagePreview.classList.add("hidden");
    safeImagePreview.removeAttribute("src");
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }
  }

  function setSelectedFile(file) {
    clearSelectedFile();
    if (!file) return;
    selectedFile = file;
    selectedFileName.textContent = file.name;
    selectedFileInfo.textContent = `${file.type || "application/octet-stream"} · ${formatBytes(file.size)}`;
    selectedFileCard.classList.remove("hidden");

    // Safe thumbnail preview ONLY for raster image MIME types (never SVG)
    if (SAFE_RASTER_MIMES.has(file.type)) {
      previewObjectUrl = URL.createObjectURL(file);
      safeImagePreview.src = previewObjectUrl;
      safeImagePreview.classList.remove("hidden");
    }
  }

  async function runFileUploadScan() {
    clearError();
    if (!selectedFile) {
      throw new Error(t("errSelectFile"));
    }
    const formData = new FormData();
    formData.append("file", selectedFile);
    const response = await fetch("/api/scan/file", {
      method: "POST",
      body: formData,
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || t("errGeneric"));
    }
    renderReport(data, false);
    await refreshHistory();
  }

  async function handlePresetClick(key, preset) {
    clearError();
    try {
      if (preset.mode === "file") {
        clearSelectedFile();
        const response = await fetch(`/api/scan/file-preset/${encodeURIComponent(key)}`, {
          method: "POST",
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || t("errGeneric"));
        renderReport(data, false);
        await refreshHistory();
        return;
      }

      const inputMap = {
        url: "input-url",
        payload: "input-payload",
        email: "input-email",
      };
      const inputEl = document.getElementById(inputMap[preset.mode]);
      if (inputEl) inputEl.value = preset.value;
      await runScan(preset.mode, preset.value);
    } catch (err) {
      showError(err.message);
    }
  }

  async function runScan(mode, value) {
    clearError();
    if (mode === "url") {
      const rep = await postJson("/api/scan/url", { url: value });
      renderReport(rep, false);
    } else if (mode === "payload") {
      const rep = await postJson("/api/scan/payload", { payload: value });
      renderReport(rep, false);
    } else if (mode === "email") {
      const rep = await postJson("/api/scan/email", { raw_email: value });
      renderReport(rep, false);
    } else if (mode === "batch") {
      const batch = await postJson("/api/scan/batch", { urls_text: value });
      renderBatchResult(batch, false);
    }
    await refreshHistory();
  }

  navBtns.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => setLanguage(btn.dataset.lang));
  });

  document.querySelectorAll(".clear-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.target);
      if (target) target.value = "";
      clearError();
    });
  });

  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput.click();
    }
  });
  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("dragover");
  });
  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropZone.classList.remove("dragover");
    if (event.dataTransfer && event.dataTransfer.files.length > 0) {
      setSelectedFile(event.dataTransfer.files[0]);
      clearError();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files.length > 0) {
      setSelectedFile(fileInput.files[0]);
      clearError();
    }
  });
  document.getElementById("clear-file-btn").addEventListener("click", () => {
    clearSelectedFile();
    clearError();
  });

  document.getElementById("fill-batch-sample").addEventListener("click", () => {
    document.getElementById("input-batch").value = [
      "https://github.com/advisories",
      "http://login.paypa1-security-check.example/verify?next=https://redirect.example",
      "https://аpple-support.example/signin",
      "https://shop.example/items?id=1' UNION SELECT username,password FROM users--",
      "https://app.example/fetch?url=http://169.254.169.254/latest/meta-data/",
    ].join("\n");
  });

  forms.forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const mode = form.dataset.mode;
      try {
        if (mode === "file") {
          await runFileUploadScan();
          return;
        }
        const inputMap = {
          url: "input-url",
          payload: "input-payload",
          email: "input-email",
          batch: "input-batch",
        };
        const value = document.getElementById(inputMap[mode]).value;
        await runScan(mode, value);
      } catch (err) {
        showError(err.message);
      }
    });
  });

  document.querySelectorAll("[data-export]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!currentReport) return;
      const fmt = btn.dataset.export;
      try {
        const response = await fetch(`/api/export/${fmt}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ report: currentReport, lang: currentLang }),
        });
        if (!response.ok) throw new Error(t("errExport"));
        const blob = await response.blob();
        const ext = fmt === "markdown" ? "md" : fmt;
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = `security-report-${currentReport.scan_id}.${ext}`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(link.href);
      } catch (err) {
        showError(err.message);
      }
    });
  });

  document.getElementById("print-report-btn").addEventListener("click", () => {
    window.print();
  });

  document.getElementById("clear-history-btn").addEventListener("click", async () => {
    await fetch("/api/history", { method: "DELETE" });
    await refreshHistory();
  });

  setLanguage("en");
})();
