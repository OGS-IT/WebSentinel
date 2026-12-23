/**
 * OGS Web Integrity Sentinel (v3.1.5) - Alpine.js SPA Controller
 * Consumes exclusively /api/v1/* endpoints.
 */
function sentinelApp() {
  return {
    user: null,
    authLoading: true,
    authError: null,
    appVersion: null,
    view: "dashboard", // 'dashboard' | 'history' | 'scan_detail'
    activeView: "dashboard",
    distributionLists: [],
    editingDistributionListId: null,
    distributionListForm: { name: "", description: "", recipients_text: "" },
    savingDistributionList: false,
    testingDistributionListId: null,
    emailPreviewModalOpen: false,
    emailPreview: null,
    shownPreviewScanIds: [],
    pendingPreviewScanIds: [],
    loadingEmailPreview: false,

    sites: [],
    dashboardFilters: { status: "", site: "", lastScan: "all" },
    selectedSite: null,
    triggeringSiteId: null,
    stoppingSiteId: null,
    stoppingScanId: null,

    availableLocales: [
      { code: "en-US", label: "Inglese (Stati Uniti) — en-US" },
      { code: "it-IT", label: "Italiano (Italia) — it-IT" },
    ],
    localeSearch: "",

    scanHistory: {
      site_id: null,
      site_name: "",
      site_root_url: "",
      page: 1,
      page_size: 15,
      total: 0,
      items: [],
    },
    historyCleanupOptions: [],
    historyCleanupOptionsSiteId: null,
    selectedHistoryScanIds: [],
    historyRequestSequence: 0,
    historyCleanupDialog: {
      open: false,
      mode: "all",
      site: null,
      scanIds: [],
      loading: false,
    },
    deleteBaselineDialog: {
      open: false,
      site: null,
      loading: false,
    },

    scanDetail: null,
    pageFilters: { url: "", languageRole: "", http: "", diffPhash: "", verdict: "", riskScore: "" },
    pageSimulationSummaries: new Map(),
    selectedPageResult: null,
    diffDetailOpen: false,
    diffReturnFocus: null,
    activeTextTab: "diff",
    artifactLines: [],
    loadingArtifactText: false,
    approvingBaseline: false,
    artifactCacheBuster: Date.now(),
    pollTimer: null,

    siteModalOpen: false,
    siteModalTab: "sito",
    editingSiteId: null,
    loadingSiteForm: false,
    savingSite: false,
    helpOpen: false,
    readmeContent: "",
    readmeError: null,
    readmeLoading: false,
    helpReturnFocus: null,
    siteForm: {
      name: "",
      root_url: "",
      context_description: "",
      static_language: "en-US",
      random_languages_count: 2,
      simulated_agents_count: 1,
      simulated_referers_count: 1,
      save_coherent_as_baseline: false,
      consider_suspicious_with_anomalies: true,
      security_check_policy: "autonomous_evidence_only",
      evaluate_random_languages_with_llm: true,
      is_active: true,
      cron_minute: "0",
      cron_hour: "*",
      cron_day: "*",
      cron_month: "*",
      cron_day_of_week: "*",
      max_pages: 15,
      fixed_pages_text: "",
      never_monitor_pages_text: "",
      notification_list_id: "",
      crawl_depth: 2,
      diff_threshold: 2.0,
      phash_threshold: 8,
    },

    toasts: [],

    get isAdmin() {
      return Boolean(this.user && Array.isArray(this.user.roles) && this.user.roles.includes("Admin"));
    },

    get canManage() {
      if (!this.user || !Array.isArray(this.user.roles)) return false;
      return this.user.roles.includes("Admin") || this.user.roles.includes("Operator");
    },

    openCreateSiteModal() {
      if (!this.isAdmin) return;
      return this.openSiteModal(null);
    },

    isSiteRunning(site) {
      return Boolean(
        site &&
        (site.last_scan_status === "RUNNING" ||
          this.scanHistory.items.some(
            (item) => item.site_id === site.id && item.status === "RUNNING"
          ))
      );
    },

    get isSelectedSiteRunning() {
      return this.isSiteRunning(this.selectedSite);
    },

    get canApproveSelectedBaseline() {
      const result = this.selectedPageResult;
      return Boolean(
        result &&
          !result.is_baseline_created &&
          !(typeof result.llm_reasoning === "string" &&
            result.llm_reasoning.startsWith("Contenuto approvato manualmente")) &&
          (Boolean(result.heuristic_changed) ||
            Number(result.diff_ratio || 0) > 0 ||
            Boolean(result.security_check?.severe?.length ||
              result.security_check?.informational?.length ||
              result.security_check?.removed?.length) ||
            (result.visual_diff_distance !== null &&
              Number(result.visual_diff_distance) > 0))
      );
    },

    get activeSitesCount() {
      return this.sites.filter((s) => s.is_active).length;
    },

    get pageResults() {
      return Array.isArray(this.scanDetail?.page_results) ? this.scanDetail.page_results : [];
    },

    get filteredPageResults() {
      const normalize = (value) => String(value ?? "").trim().toLocaleLowerCase();
      const filters = Object.fromEntries(
        Object.entries(this.pageFilters).map(([key, value]) => [key, normalize(value)])
      );
      const number = "[+-]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)";
      const rangePattern = new RegExp(`^(${number})\\s*-\\s*(${number})$`);
      const numberPattern = new RegExp(`^(${number})$`);
      const matchesNumeric = (query, values, text) => {
        if (!query) return true;
        const range = query.match(rangePattern);
        const minimum = query.match(numberPattern);
        if (range || minimum) {
          const lower = Number((range || minimum)[1]);
          const upper = range ? Number(range[2]) : Infinity;
          return values.some((value) =>
            value !== null && value !== undefined && value !== "" &&
            Number.isFinite(Number(value)) && Number(value) >= lower && Number(value) <= upper
          );
        }
        return normalize(text).includes(query);
      };
      return this.pageResults.filter((row) => {
        const role = row.language === this.scanDetail?.site_static_language
          ? "Riferimento"
          : `Random vs ${row.compared_baseline_language || this.scanDetail?.site_static_language || ""}`;
        const languageText = [
          row.language, role, row.simulated_agent || "N/D",
          row.simulated_referer === "" ? "Diretto" : (row.simulated_referer || "N/D"),
        ].join(" ");
        const diffText = [
          row.is_baseline_created ? "Baseline Iniziale" :
            (typeof row.diff_ratio === "number" ? `${row.diff_ratio.toFixed(2)}%` : row.diff_ratio),
          row.baseline_promoted && !row.is_baseline_created ? "Nuova baseline" : "",
          row.visual_diff_distance != null ? `pHash: ${row.visual_diff_distance}` : "",
        ].join(" ");
        return normalize(row.page_url).includes(filters.url) &&
          normalize(languageText).includes(filters.languageRole) &&
          normalize(row.http_status ?? "-").includes(filters.http) &&
          matchesNumeric(filters.diffPhash, [row.diff_ratio, row.visual_diff_distance], diffText) &&
          normalize(row.llm_verdict || "Non invocato (invariato)").includes(filters.verdict) &&
          matchesNumeric(filters.riskScore, [row.llm_risk_score],
            row.llm_risk_score != null ? `${row.llm_risk_score} / 100` : "-");
      });
    },

    resetPageFilters() {
      this.pageFilters = { url: "", languageRole: "", http: "", diffPhash: "", verdict: "", riskScore: "" };
    },

    get selectableHistoryScanIds() {
      return this.historyCleanupOptions
        .filter((item) => item.selectable)
        .map((item) => item.scan_id);
    },

    get allSelectableHistoryScansSelected() {
      return this.selectableHistoryScanIds.length > 0 &&
        this.selectableHistoryScanIds.every((scanId) => this.selectedHistoryScanIds.includes(scanId));
    },

    get someSelectableHistoryScansSelected() {
      const selectedCount = this.selectableHistoryScanIds.filter(
        (scanId) => this.selectedHistoryScanIds.includes(scanId)
      ).length;
      return selectedCount > 0 && selectedCount < this.selectableHistoryScanIds.length;
    },

    get hasSelectedHistoryScans() {
      return this.selectedHistoryScanIds.some((scanId) =>
        this.isHistoryScanSelectable(scanId)
      );
    },

    get historyCleanupPrompt() {
      return this.historyCleanupDialog.mode === "all"
        ? "Vuoi veramente eliminare tutto lo storico di scansioni per il Sito corrente?"
        : "Vuoi veramente eliminare tutto lo storico delle scansioni selezionate per il Sito corrente?";
    },

    get filteredSites() {
      const stateFilter = this.dashboardFilters.status;
      const siteQuery = String(this.dashboardFilters.site || "").trim().toLocaleLowerCase();
      const lastScanFilter = this.dashboardFilters.lastScan;
      const now = Date.now();
      const thresholds = { "24h": 24 * 60 * 60 * 1000, "7d": 7 * 24 * 60 * 60 * 1000 };
      return this.sites
        .filter((site) => {
          const state = this.dashboardStatus(site);
          if (stateFilter === "SOSPESO" ? site.is_active : (stateFilter && state !== stateFilter)) {
            return false;
          }
          if (siteQuery && ![site.name, site.root_url, site.context_description]
            .some((value) => String(value || "").toLocaleLowerCase().includes(siteQuery))) {
            return false;
          }
          const timestamp = site.last_scan_at ? Date.parse(site.last_scan_at) : NaN;
          if (lastScanFilter === "never" && Number.isFinite(timestamp)) return false;
          if (lastScanFilter === "24h" && (!Number.isFinite(timestamp) || now - timestamp > thresholds["24h"])) return false;
          if (lastScanFilter === "7d" && (!Number.isFinite(timestamp) || now - timestamp > thresholds["7d"])) return false;
          if (lastScanFilter === "older7d" && (!Number.isFinite(timestamp) || now - timestamp <= thresholds["7d"])) return false;
          return true;
        })
        .sort((a, b) => {
          const priority = { ALERT: 0, WARNING: 1, RUNNING: 2, FAILED: 3, CANCELLED: 4, CLEAN: 5, "N/D": 6 };
          const stateOrder = (priority[this.dashboardStatus(a)] ?? 7) - (priority[this.dashboardStatus(b)] ?? 7);
          if (stateOrder) return stateOrder;
          const nameOrder = String(a.name || "").localeCompare(String(b.name || ""), "it", { sensitivity: "base" });
          return nameOrder || Number(a.id) - Number(b.id);
        });
    },

    get parsedFixedPagesCount() {
      return String(this.siteForm.fixed_pages_text || "")
        .split(/\r?\n/)
        .filter((line) => line.trim().length > 0).length;
    },

    get openAlertsCount() {
      return this.sites.filter(
        (s) => s.last_overall_verdict === "ALERT" || s.last_overall_verdict === "WARNING"
      ).length;
    },

    get latestGlobalScanLabel() {
      const timestamps = this.sites
        .map((s) => s.last_scan_at)
        .filter((dt) => Boolean(dt))
        .sort()
        .reverse();
      return timestamps.length > 0 ? this.formatDateTime(timestamps[0]) : "Nessuna scansione";
    },

    get filteredLocales() {
      const query = String(this.localeSearch || "").trim().toLowerCase();
      const selectedCode = String(this.siteForm.static_language || "en-US").trim();
      const list = Array.isArray(this.availableLocales) ? this.availableLocales : [];
      if (!query) {
        return list;
      }
      return list.filter(
        (item) =>
          item.code === selectedCode ||
          item.code.toLowerCase().includes(query) ||
          item.label.toLowerCase().includes(query)
      );
    },

    async init() {
      try {
        const shown = JSON.parse(sessionStorage.getItem("sentinelShownPreviewScanIds") || "[]");
        if (Array.isArray(shown)) this.shownPreviewScanIds = shown.filter(Number.isInteger);
      } catch (err) {
        console.warn("Impossibile leggere le anteprime già visualizzate:", err);
      }
      const params = new URLSearchParams(window.location.search);
      if (params.get("auth_error") === "unauthorized_role") {
        this.authError = "unauthorized_role";
        sessionStorage.removeItem("sentinelScanLink");
        window.history.replaceState({}, document.title, window.location.pathname);
      }
      const siteId = params.get("site_id");
      const scanId = params.get("scan_id");
      if (/^[1-9]\d*$/.test(siteId || "") && /^[1-9]\d*$/.test(scanId || "")) {
        sessionStorage.setItem("sentinelScanLink", JSON.stringify({ siteId, scanId }));
      }
      await Promise.all([this.loadAppVersion(), this.fetchCurrentUser()]);
      if (this.user) {
        await Promise.all([this.loadLocales(), this.loadSites(), this.loadDistributionLists()]);
        const savedLink = sessionStorage.getItem("sentinelScanLink");
        if (savedLink) {
          sessionStorage.removeItem("sentinelScanLink");
          window.history.replaceState({}, document.title, window.location.pathname);
          try {
            const link = JSON.parse(savedLink);
            const [site, scan] = await Promise.all([
              this.apiFetch(`/api/v1/sites/${encodeURIComponent(link.siteId)}`),
              this.apiFetch(`/api/v1/scans/${encodeURIComponent(link.scanId)}`),
            ]);
            if (scan.site_id !== site.id) throw new Error("La scansione non appartiene al sito indicato.");
            await this.openScanDetail(scan.id, site);
          } catch (err) {
            this.notify(`Impossibile aprire la scansione: ${err.message}`, "error");
          }
        }
      }
    },

    dashboardStatus(site) {
      if (site.last_scan_status === "RUNNING") return "RUNNING";
      if (site.last_scan_status === "FAILED") return "FAILED";
      if (site.last_scan_status === "CANCELLED") return "CANCELLED";
      return site.last_overall_verdict || "N/D";
    },

    resetDashboardFilters() {
      this.dashboardFilters = { status: "", site: "", lastScan: "all" };
    },

    async loadAppVersion() {
      try {
        const health = await this.apiFetch("/health");
        this.appVersion = typeof health.version === "string" ? health.version : null;
      } catch (err) {
        console.warn("Impossibile caricare la versione applicativa:", err);
      }
    },

    syncScanPolling() {
      const shouldPoll =
        (this.view === "dashboard" && this.sites.some((site) => this.isSiteRunning(site))) ||
        (this.view === "history" && this.isSelectedSiteRunning);
      if (!shouldPoll) {
        this.stopPolling();
        return;
      }
      if (this.pollTimer) return;

      this.pollTimer = setInterval(async () => {
        if (this.view === "dashboard") {
          await this.loadSites();
          return;
        }
        if (this.view !== "history" || !this.selectedSite) {
          this.stopPolling();
          return;
        }
        try {
          this.scanHistory = await this.apiFetch(
            `/api/v1/sites/${this.selectedSite.id}/scans?page=${this.scanHistory.page}&page_size=${this.scanHistory.page_size}`
          );
          const [site, cleanupSelection] = await Promise.all([
            this.apiFetch(`/api/v1/sites/${this.selectedSite.id}`),
            this.apiFetch(`/api/v1/sites/${this.selectedSite.id}/scans/cleanup-selection`),
          ]);
          this.selectedSite = site;
          this.setHistoryCleanupOptions(cleanupSelection.items || []);
          this.syncScanPolling();
          for (const item of this.scanHistory.items) {
            if (item.has_notification_preview) {
              await this.openEmailPreview(item.id);
            }
          }
        } catch (err) {
          this.stopPolling();
          this.notify(err.message, "error");
        }
      }, 3000);
    },

    notify(message, type = "info") {
      const id = Date.now() + Math.random();
      this.toasts.push({ id, message, type });
      setTimeout(() => {
        this.dismissToast(id);
      }, 5000);
    },

    dismissToast(id) {
      this.toasts = this.toasts.filter((t) => t.id !== id);
    },

    async apiFetch(url, options = {}) {
      const response = await fetch(url, {
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          ...(options.headers || {}),
        },
        ...options,
      });

      if (response.status === 401) {
        this.user = null;
        throw new Error("Sessione non autenticata o scaduta.");
      }

      if (response.status === 403 && url === "/api/v1/auth/me") {
        this.user = null;
        this.authError = "unauthorized_role";
      }

      if (response.status === 204) {
        return null;
      }

      const contentType = response.headers.get("content-type") || "";
      if (!response.ok) {
        let errDetail = `Errore HTTP ${response.status}`;
        if (contentType.includes("application/json")) {
          const errJson = await response.json();
          errDetail = Array.isArray(errJson.detail)
            ? errJson.detail.map((item) => item.msg || String(item)).join("; ")
            : (errJson.detail || errDetail);
        }
        if (response.status === 403 &&
            errDetail === "Accesso negato: nessun ruolo applicativo assegnato all'utente.") {
          this.user = null;
          this.authError = "unauthorized_role";
          this.stopPolling();
        }
        throw new Error(errDetail);
      }

      if (contentType.includes("application/json")) {
        return await response.json();
      }
      return await response.text();
    },

    async fetchCurrentUser() {
      this.authLoading = true;
      try {
        this.user = await this.apiFetch("/api/v1/auth/me");
      } catch (_) {
        this.user = null;
      } finally {
        this.authLoading = false;
      }
    },

    async logout() {
      try {
        await this.apiFetch("/api/v1/auth/logout", { method: "POST" });
        this.user = null;
        this.stopPolling();
        this.notify("Logout effettuato.", "info");
      } catch (err) {
        this.notify(err.message, "error");
      }
    },

    stopPolling() {
      if (this.pollTimer) {
        clearInterval(this.pollTimer);
        this.pollTimer = null;
      }
    },

    async goDashboard() {
      this.stopPolling();
      this.activeView = "dashboard";
      this.view = "dashboard";
      this.selectedPageResult = null;
      await this.loadSites();
    },

    async loadLocales() {
      try {
        const locales = await this.apiFetch("/api/v1/sites/languages");
        if (Array.isArray(locales) && locales.length > 0) {
          this.availableLocales = locales;
        }
      } catch (err) {
        console.warn("Impossibile caricare il catalogo completo delle lingue:", err);
      }
    },

    async loadSites() {
      try {
        const previous = new Map(this.sites.map((site) => [site.id, site]));
        this.sites = await this.apiFetch("/api/v1/sites");
        this.syncScanPolling();
        const history = this.scanHistory;
        if (this.view === "dashboard" &&
            this.sites.some((site) => site.id === history.site_id) &&
            history.items.some((item) => item.status === "RUNNING")) {
          const site = this.sites.find((item) => item.id === history.site_id);
          const items = await Promise.all(history.items.map(async (item) => {
            if (item.site_id !== site.id || item.status !== "RUNNING") return item;
            const scan = item.id === site.last_scan_id
              ? { status: site.last_scan_status }
              : await this.apiFetch(`/api/v1/scans/${item.id}`);
            return { ...item, status: scan.status };
          }));
          if (this.view === "dashboard" && this.scanHistory === history) {
            this.scanHistory = { ...history, items };
            this.syncScanPolling();
          }
        }
        for (const site of this.sites) {
          const old = previous.get(site.id);
          if (old && site.last_scan_has_notification_preview &&
              (old.last_scan_status === "RUNNING" || old.last_scan_id !== site.last_scan_id ||
               !old.last_scan_has_notification_preview)) {
            await this.openEmailPreview(site.last_scan_id);
          }
        }
      } catch (err) {
        this.notify(err.message, "error");
      }
    },

    hasShownEmailPreview(scanId) {
      return this.shownPreviewScanIds.includes(Number(scanId));
    },

    markEmailPreviewShown(scanId) {
      this.shownPreviewScanIds.push(Number(scanId));
      try {
        sessionStorage.setItem("sentinelShownPreviewScanIds", JSON.stringify(this.shownPreviewScanIds));
      } catch (err) {
        console.warn("Impossibile salvare le anteprime visualizzate:", err);
      }
    },

    async openEmailPreview(scanId) {
      const id = Number(scanId);
      if (!Number.isInteger(id) || id < 1 || this.hasShownEmailPreview(id) ||
          this.pendingPreviewScanIds.includes(id)) return;
      this.pendingPreviewScanIds.push(id);
      await this.showNextEmailPreview();
    },

    async showNextEmailPreview() {
      if (this.emailPreviewModalOpen || this.loadingEmailPreview) return;
      this.loadingEmailPreview = true;
      try {
        while (this.pendingPreviewScanIds.length > 0) {
          const id = this.pendingPreviewScanIds.shift();
          if (this.hasShownEmailPreview(id)) continue;
          try {
            const preview = await this.apiFetch(`/api/v1/scans/${id}/notification-preview`);
            if (!preview || typeof preview.html_body !== "string" || preview.html_body.trim().length === 0) {
              this.notify(`Anteprima HTML non disponibile per la scansione #${id}.`, "error");
              continue;
            }
            this.emailPreview = preview;
            this.emailPreviewModalOpen = true;
            this.markEmailPreviewShown(id);
            break;
          } catch (err) {
            this.notify(`Impossibile aprire l'anteprima della scansione #${id}: ${err.message}`, "error");
          }
        }
      } finally {
        this.loadingEmailPreview = false;
      }
    },

    async closeEmailPreviewModal() {
      this.emailPreviewModalOpen = false;
      this.emailPreview = null;
      await this.showNextEmailPreview();
    },

    async loadDistributionLists() {
      try {
        this.distributionLists = await this.apiFetch("/api/v1/distribution-lists");
      } catch (err) {
        this.notify(err.message, "error");
      }
    },

    async openGeneralSettings() {
      this.stopPolling();
      this.activeView = "settings";
      this.resetDistributionListForm();
      await this.loadDistributionLists();
    },

    async backToDashboard() {
      this.activeView = "dashboard";
      await this.goDashboard();
    },

    resetDistributionListForm() {
      this.editingDistributionListId = null;
      this.distributionListForm = { name: "", description: "", recipients_text: "" };
    },

    editDistributionList(list) {
      this.editingDistributionListId = list.id;
      this.distributionListForm = {
        name: list.name,
        description: list.description,
        recipients_text: list.recipients.join("\n"),
      };
    },

    async saveDistributionList() {
      this.savingDistributionList = true;
      const payload = {
        name: this.distributionListForm.name.trim(),
        description: this.distributionListForm.description.trim(),
        recipients: this.distributionListForm.recipients_text.split(/[\n,]+/)
          .map((item) => item.trim()).filter(Boolean),
      };
      try {
        const id = this.editingDistributionListId;
        await this.apiFetch(id ? `/api/v1/distribution-lists/${id}` : "/api/v1/distribution-lists", {
          method: id ? "PATCH" : "POST", body: JSON.stringify(payload),
        });
        this.resetDistributionListForm();
        await this.loadDistributionLists();
        this.notify("Lista di distribuzione salvata.", "success");
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.savingDistributionList = false;
      }
    },

    async deleteDistributionList(list) {
      if (list.in_use) return;
      if (!confirm(`Confermi l'eliminazione della lista "${list.name}"?`)) return;
      try {
        await this.apiFetch(`/api/v1/distribution-lists/${list.id}`, { method: "DELETE" });
        if (this.editingDistributionListId === list.id) this.resetDistributionListForm();
        await this.loadDistributionLists();
        this.notify("Lista di distribuzione eliminata.", "info");
      } catch (err) {
        this.notify(err.message, "error");
        await this.loadDistributionLists();
      }
    },

    async testDistributionList(list) {
      if (this.testingDistributionListId !== null) return;
      if (!confirm(`Inviare un'email di test a "${list.name}"?`)) return;
      this.testingDistributionListId = list.id;
      try {
        const result = await this.apiFetch(`/api/v1/distribution-lists/${list.id}/test-send`, { method: "POST" });
        this.notify(result.message, result.success ? "success" : (result.mode === "disabled" ? "info" : "error"));
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.testingDistributionListId = null;
      }
    },

    async openSiteModal(site) {
      this.siteModalTab = "sito";
      this.localeSearch = "";
      await this.loadDistributionLists();
      if (!this.availableLocales || this.availableLocales.length <= 2) {
        await this.loadLocales();
      }

      if (site) {
        const targetId = site.id;
        this.editingSiteId = targetId;
        Object.assign(this.siteForm, {
          name: site.name ?? "",
          root_url: site.root_url ?? "",
          context_description: site.context_description ?? "",
          static_language: site.static_language || "en-US",
          random_languages_count:
            site.random_languages_count !== undefined && site.random_languages_count !== null
              ? Number(site.random_languages_count)
              : 2,
          simulated_agents_count: Number(site.simulated_agents_count ?? 1),
          simulated_referers_count: Number(site.simulated_referers_count ?? 1),
          save_coherent_as_baseline: site.save_coherent_as_baseline ?? false,
          consider_suspicious_with_anomalies: site.consider_suspicious_with_anomalies ?? true,
          security_check_policy: site.security_check_policy || "autonomous_evidence_only",
          evaluate_random_languages_with_llm:
            site.evaluate_random_languages_with_llm !== undefined &&
            site.evaluate_random_languages_with_llm !== null
              ? Boolean(site.evaluate_random_languages_with_llm)
              : true,
          is_active:
            site.is_active !== undefined && site.is_active !== null
              ? Boolean(site.is_active)
              : true,
          cron_minute: site.cron_minute || "0",
          cron_hour: site.cron_hour || "*",
          cron_day: site.cron_day || "*",
          cron_month: site.cron_month || "*",
          cron_day_of_week: site.cron_day_of_week || "*",
          max_pages: Number(site.max_pages ?? 15),
          fixed_pages_text: Array.isArray(site.fixed_pages) ? site.fixed_pages.join("\n") : "",
          never_monitor_pages_text: Array.isArray(site.never_monitor_pages)
            ? site.never_monitor_pages.join("\n")
            : "",
          notification_list_id: site.notification_list_id ? String(site.notification_list_id) : "",
          crawl_depth: Number(site.crawl_depth ?? 2),
          diff_threshold: Number(site.diff_threshold ?? 2.0),
          phash_threshold: Number(site.phash_threshold ?? 8),
        });
        this.siteModalOpen = true;
        this.loadingSiteForm = true;

        try {
          const freshSite = await this.apiFetch(`/api/v1/sites/${targetId}`);
          if (this.siteModalOpen && this.editingSiteId === targetId && freshSite) {
            Object.assign(this.siteForm, {
              name: freshSite.name ?? "",
              root_url: freshSite.root_url ?? "",
              context_description: freshSite.context_description ?? "",
              static_language: freshSite.static_language || "en-US",
              random_languages_count:
                freshSite.random_languages_count !== undefined &&
                freshSite.random_languages_count !== null
                  ? Number(freshSite.random_languages_count)
                  : 2,
              simulated_agents_count: Number(freshSite.simulated_agents_count ?? 1),
              simulated_referers_count: Number(freshSite.simulated_referers_count ?? 1),
              save_coherent_as_baseline: freshSite.save_coherent_as_baseline ?? false,
              consider_suspicious_with_anomalies: freshSite.consider_suspicious_with_anomalies ?? true,
              security_check_policy: freshSite.security_check_policy || "autonomous_evidence_only",
              evaluate_random_languages_with_llm: Boolean(
                freshSite.evaluate_random_languages_with_llm
              ),
              is_active: Boolean(freshSite.is_active),
              cron_minute: freshSite.cron_minute || "0",
              cron_hour: freshSite.cron_hour || "*",
              cron_day: freshSite.cron_day || "*",
              cron_month: freshSite.cron_month || "*",
              cron_day_of_week: freshSite.cron_day_of_week || "*",
              max_pages: Number(freshSite.max_pages ?? 15),
              fixed_pages_text: Array.isArray(freshSite.fixed_pages) ? freshSite.fixed_pages.join("\n") : "",
              never_monitor_pages_text: Array.isArray(freshSite.never_monitor_pages)
                ? freshSite.never_monitor_pages.join("\n")
                : "",
              notification_list_id: freshSite.notification_list_id ? String(freshSite.notification_list_id) : "",
              crawl_depth: Number(freshSite.crawl_depth ?? 2),
              diff_threshold: Number(freshSite.diff_threshold ?? 2.0),
              phash_threshold: Number(freshSite.phash_threshold ?? 8),
            });
            const idx = this.sites.findIndex((s) => s.id === targetId);
            if (idx !== -1) {
              this.sites[idx] = freshSite;
            }
          }
        } catch (err) {
          this.notify(`Impossibile aggiornare i dati dal server: ${err.message}`, "error");
        } finally {
          this.loadingSiteForm = false;
        }
      } else {
        this.editingSiteId = null;
        this.loadingSiteForm = false;
        Object.assign(this.siteForm, {
          name: "",
          root_url: "",
          context_description: "",
          static_language: "en-US",
          random_languages_count: 2,
          simulated_agents_count: 1,
          simulated_referers_count: 1,
          save_coherent_as_baseline: false,
          consider_suspicious_with_anomalies: true,
          security_check_policy: "autonomous_evidence_only",
          evaluate_random_languages_with_llm: true,
          is_active: true,
          cron_minute: "0",
          cron_hour: "*",
          cron_day: "*",
          cron_month: "*",
          cron_day_of_week: "*",
          max_pages: 15,
          fixed_pages_text: "",
          never_monitor_pages_text: "",
          notification_list_id: "",
          crawl_depth: 2,
          diff_threshold: 2.0,
          phash_threshold: 8,
        });
        this.siteModalOpen = true;
      }
    },

    handleSiteFormInvalid(event) {
      const control = event?.target;
      const form = control?.form;
      if (!form || form.querySelector(":invalid") !== control) return;
      const tabContainer = control.closest?.("[data-site-tab]");
      if (tabContainer && ["sito", "scansione"].includes(tabContainer.dataset.siteTab)) {
        this.siteModalTab = tabContainer.dataset.siteTab;
        // Native validation focuses synchronously, before Alpine updates x-show.
        for (const panel of form.querySelectorAll("[data-site-tab]")) {
          if (panel === tabContainer) panel.style.removeProperty("display");
          else panel.style.display = "none";
        }
      }
    },

    async saveSite() {
      this.savingSite = true;
      const payload = {
        name: String(this.siteForm.name || "").trim(),
        root_url: String(this.siteForm.root_url || "").trim(),
        context_description: String(this.siteForm.context_description ?? "").trim(),
        static_language: String(this.siteForm.static_language || "en-US").trim(),
        random_languages_count: Number(this.siteForm.random_languages_count ?? 2),
        simulated_agents_count: Number(this.siteForm.simulated_agents_count ?? 1),
        simulated_referers_count: Number(this.siteForm.simulated_referers_count ?? 1),
        save_coherent_as_baseline: Boolean(this.siteForm.save_coherent_as_baseline),
        consider_suspicious_with_anomalies: Boolean(this.siteForm.consider_suspicious_with_anomalies),
        security_check_policy: this.siteForm.security_check_policy,
        evaluate_random_languages_with_llm: Boolean(
          this.siteForm.evaluate_random_languages_with_llm
        ),
        is_active: Boolean(this.siteForm.is_active),
        cron_minute: String(this.siteForm.cron_minute || "").trim(),
        cron_hour: String(this.siteForm.cron_hour || "").trim(),
        cron_day: String(this.siteForm.cron_day || "").trim(),
        cron_month: String(this.siteForm.cron_month || "").trim(),
        cron_day_of_week: String(this.siteForm.cron_day_of_week || "").trim(),
        max_pages: Number(this.siteForm.max_pages),
        fixed_pages: String(this.siteForm.fixed_pages_text || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line.length > 0),
        never_monitor_pages: String(this.siteForm.never_monitor_pages_text || "")
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line.length > 0),
        notification_list_id: this.siteForm.notification_list_id ? Number(this.siteForm.notification_list_id) : null,
        crawl_depth: Number(this.siteForm.crawl_depth),
        diff_threshold: Number(this.siteForm.diff_threshold),
        phash_threshold: Number(this.siteForm.phash_threshold ?? 8),
      };

      try {
        if (this.editingSiteId) {
          await this.apiFetch(`/api/v1/sites/${this.editingSiteId}`, {
            method: "PATCH",
            body: JSON.stringify(payload),
          });
          this.notify("Configurazione sito aggiornata.", "success");
        } else {
          await this.apiFetch("/api/v1/sites", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          this.notify("Nuovo sito istituzionale aggiunto al monitoraggio.", "success");
        }
        this.siteModalOpen = false;
        await this.loadSites();
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.savingSite = false;
      }
    },

    async deleteSite(site) {
      if (!confirm(`Confermi l'eliminazione del sito "${site.name}" e di tutto lo storico scansioni?`)) {
        return;
      }
      try {
        await this.apiFetch(`/api/v1/sites/${site.id}`, { method: "DELETE" });
        this.notify(`Sito "${site.name}" eliminato.`, "info");
        await this.loadSites();
      } catch (err) {
        this.notify(err.message, "error");
      }
    },

    deleteSiteBaselines(site) {
      if (!this.isAdmin || !site) return;
      this.deleteBaselineDialog = { open: true, site, loading: false };
    },

    async confirmDeleteSiteBaselines() {
      const dialog = this.deleteBaselineDialog;
      if (!this.isAdmin || !dialog.open || !dialog.site || dialog.loading) return;
      dialog.loading = true;
      try {
        const result = await this.apiFetch(
          `/api/v1/sites/${dialog.site.id}/delete-baselines`,
          { method: "POST" }
        );
        dialog.open = false;
        this.notify(
          `Eliminate ${result.deleted_count} baseline su ${result.pages_count} URL; ` +
            `${result.scans_unchanged} scansioni mantenute e ${result.remaining_baselines} baseline residue.`,
          result.deleted_count > 0 ? "success" : "info"
        );

        await this.loadSites();
        const updatedSite = this.sites.find((site) => site.id === dialog.site.id) || dialog.site;
        if (this.selectedSite?.id === dialog.site.id) {
          this.selectedSite = updatedSite;
        }
        if (this.view === "history" && this.selectedSite?.id === dialog.site.id) {
          await this.openSiteHistory(updatedSite, this.scanHistory.page);
        } else if (
          this.view === "scan_detail" &&
          this.scanDetail?.site_id === dialog.site.id
        ) {
          await this.fetchScanDetailData(this.scanDetail.id);
        }
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.deleteBaselineDialog.loading = false;
      }
    },

    async triggerScan(site) {
      this.triggeringSiteId = site.id;
      try {
        const res = await this.apiFetch(`/api/v1/sites/${site.id}/scan`, {
          method: "POST",
        });
        this.notify(
          `Scansione #${res.scan_id} avviata: ${res.random_languages_count} lingue randomiche, ` +
            `${res.simulated_agents_count} agent e ${res.simulated_referers_count} referer per pagina.`,
          "success"
        );
        await this.openScanDetail(res.scan_id, site);
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.triggeringSiteId = null;
      }
    },

    async stopSiteScan(site) {
      this.stoppingSiteId = site.id;
      try {
        const res = await this.apiFetch(`/api/v1/sites/${site.id}/scan/stop`, {
          method: "POST",
        });
        this.notify(
          `Richiesta di interruzione per la scansione #${res.scan_id} inviata.`,
          "success"
        );
        await this.loadSites();
        if (this.view === "history" && this.selectedSite?.id === site.id) {
          const updatedSite = this.sites.find((item) => item.id === site.id);
          if (updatedSite) this.selectedSite = updatedSite;
          await this.openSiteHistory(this.selectedSite, this.scanHistory.page);
        }
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.stoppingSiteId = null;
        this.syncScanPolling();
      }
    },

    async stopCurrentScan() {
      if (!this.scanDetail || this.scanDetail.status !== "RUNNING") return;
      const scanId = this.scanDetail.id;
      this.stoppingScanId = scanId;
      try {
        const res = await this.apiFetch(`/api/v1/scans/${scanId}/stop`, {
          method: "POST",
        });
        this.notify(`Richiesta di interruzione per la scansione #${res.scan_id} inviata.`, "success");
        if (this.view === "scan_detail" && this.scanDetail?.id === scanId) {
          await this.fetchScanDetailData(scanId);
          if (this.scanDetail?.id === scanId && this.scanDetail.status !== "RUNNING") {
            this.stopPolling();
          }
        }
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.stoppingScanId = null;
      }
    },

    async openSiteHistory(site, page = 1) {
      this.stopPolling();
      const requestSequence = ++this.historyRequestSequence;
      const previousSiteId = this.selectedSite?.id;
      if (site) {
        this.selectedSite = site;
      }
      if (!this.selectedSite) return;
      if (previousSiteId !== this.selectedSite.id) {
        this.selectedHistoryScanIds = [];
        this.historyCleanupOptions = [];
      }

      this.view = "history";
      this.selectedPageResult = null;
      const requestedSiteId = this.selectedSite.id;
      this.historyCleanupOptions = [];
      this.historyCleanupOptionsSiteId = null;
      try {
        const [history, cleanupSelection] = await Promise.all([
          this.apiFetch(
            `/api/v1/sites/${requestedSiteId}/scans?page=${page}&page_size=${this.scanHistory.page_size}`
          ),
          this.apiFetch(`/api/v1/sites/${requestedSiteId}/scans/cleanup-selection`),
        ]);
        if (
          requestSequence !== this.historyRequestSequence ||
          this.view !== "history" ||
          this.selectedSite?.id !== requestedSiteId
        ) {
          return;
        }
        this.scanHistory = history;
        this.setHistoryCleanupOptions(cleanupSelection.items || [], requestedSiteId);
        this.syncScanPolling();
      } catch (err) {
        if (requestSequence === this.historyRequestSequence) {
          this.historyCleanupOptions = [];
          this.historyCleanupOptionsSiteId = null;
          this.notify(err.message, "error");
        }
      }
    },

    setHistoryCleanupOptions(options, siteId = this.selectedSite?.id) {
      this.historyCleanupOptions = Array.isArray(options)
        ? options
            .filter(
              (item) =>
                item &&
                Number.isInteger(Number(item.scan_id)) &&
                Number(item.scan_id) > 0
            )
            .map((item) => ({
              ...item,
              scan_id: Number(item.scan_id),
              selectable: item.selectable === true,
            }))
        : [];
      this.historyCleanupOptionsSiteId = siteId ?? null;
      const selectableIds = new Set(this.selectableHistoryScanIds);
      this.selectedHistoryScanIds = this.selectedHistoryScanIds.filter(
        (scanId) => selectableIds.has(scanId)
      );
    },

    isHistoryScanSelectable(scanId) {
      return this.historyCleanupOptionsSiteId === this.selectedSite?.id &&
        this.historyCleanupOptions.some(
          (item) => item.scan_id === scanId && item.selectable
        );
    },

    historyScanSelectionReason(scanId) {
      return this.historyCleanupOptions.find((item) => item.scan_id === scanId)?.reason || "";
    },

    toggleHistoryScan(scanId, checked) {
      const selected = new Set(this.selectedHistoryScanIds);
      if (checked && this.isHistoryScanSelectable(scanId)) selected.add(scanId);
      else selected.delete(scanId);
      this.selectedHistoryScanIds = [...selected];
    },

    toggleAllHistoryScans(checked) {
      this.selectedHistoryScanIds = checked ? [...this.selectableHistoryScanIds] : [];
    },

    openHistoryCleanup(site, mode) {
      if (!this.isAdmin || !site) return;
      const scanIds = mode === "selected"
        ? this.selectedHistoryScanIds.filter((scanId) =>
            this.isHistoryScanSelectable(scanId)
          )
        : [];
      if (mode === "selected" && scanIds.length === 0) {
        this.notify("Seleziona almeno una scansione da pulire.", "info");
        return;
      }
      this.historyCleanupDialog = {
        open: true,
        mode,
        site,
        scanIds,
        loading: false,
      };
    },

    async confirmHistoryCleanup() {
      const dialog = this.historyCleanupDialog;
      if (!this.isAdmin || !dialog.open || !dialog.site || dialog.loading) return;
      dialog.loading = true;
      try {
        const result = await this.apiFetch(
          `/api/v1/sites/${dialog.site.id}/cleanup-history`,
          {
            method: "POST",
            body: JSON.stringify({
              mode: dialog.mode,
              ...(dialog.mode === "selected" ? { scan_ids: dialog.scanIds } : {}),
            }),
          }
        );
        this.historyCleanupDialog.open = false;
        this.notify(
          `Pulizia completata: ${result.deleted} scansioni eliminate, ` +
            `${result.protected_pages} pagine protette, ${result.skipped_protected} scansioni ` +
            `mantenute per protezione e ${result.skipped_running} in corso saltate.`,
          result.deleted > 0 ? "success" : "info"
        );
        if (dialog.mode === "selected") {
          const removedIds = new Set(dialog.scanIds);
          this.selectedHistoryScanIds = this.selectedHistoryScanIds.filter(
            (scanId) => !removedIds.has(scanId)
          );
        }
        await this.loadSites();
        if (this.view === "history" && this.selectedSite?.id === dialog.site.id) {
          this.selectedSite = this.sites.find((item) => item.id === dialog.site.id) || dialog.site;
          const remainingTotal = Math.max(0, this.scanHistory.total - result.deleted);
          const lastPage = Math.max(
            1,
            Math.ceil(remainingTotal / this.scanHistory.page_size)
          );
          await this.openSiteHistory(this.selectedSite, Math.min(this.scanHistory.page, lastPage));
        }
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.historyCleanupDialog.loading = false;
      }
    },

    async changeHistoryPage(newPage) {
      if (newPage < 1) return;
      await this.openSiteHistory(this.selectedSite, newPage);
    },

    async openScanDetail(scanId, site = null) {
      this.stopPolling();
      if (site) {
        this.selectedSite = site;
      }
      this.view = "scan_detail";
      this.selectedPageResult = null;
      await this.fetchScanDetailData(scanId);

      if (this.scanDetail && this.scanDetail.status === "RUNNING") {
        this.pollTimer = setInterval(async () => {
          await this.fetchScanDetailData(scanId);
          if (!this.scanDetail || this.scanDetail.status !== "RUNNING") {
            this.stopPolling();
          }
        }, 3000);
      }
    },

    async refreshScanDetail() {
      if (!this.scanDetail) return;
      await this.fetchScanDetailData(this.scanDetail.id);
    },

    async fetchScanDetailData(scanId) {
      try {
        const data = await this.apiFetch(`/api/v1/scans/${scanId}`);
        this.scanDetail = data;
        const pageResults = Array.isArray(data.page_results) ? data.page_results : [];
        this.pageSimulationSummaries = this.buildPageSimulationSummaries(pageResults);
        if (!this.selectedSite) {
          this.selectedSite = {
            id: data.site_id,
            name: data.site_name,
            root_url: data.site_root_url,
          };
        }
        if (this.selectedPageResult) {
          const updatedRow = pageResults.find((r) => r.id === this.selectedPageResult.id);
          if (updatedRow) {
            this.selectedPageResult = updatedRow;
          }
        }
        if (data.has_notification_preview) {
          await this.openEmailPreview(data.id);
        }
      } catch (err) {
        this.stopPolling();
        this.notify(err.message, "error");
      }
    },

    async inspectPageResult(row, triggerElement = null) {
      this.diffReturnFocus = triggerElement || document.activeElement;
      this.diffDetailOpen = true;
      this.selectedPageResult = row;
      this.artifactCacheBuster = Date.now();
      await this.loadArtifactText(row.id, "diff");
    },

    closeDiffDetail() {
      this.diffDetailOpen = false;
      const returnFocus = this.diffReturnFocus;
      this.diffReturnFocus = null;
      if (returnFocus?.isConnected) returnFocus.focus();
    },

    async openHelp(triggerElement = null) {
      this.helpReturnFocus = triggerElement || document.activeElement;
      this.helpOpen = true;
      this.readmeLoading = true;
      this.readmeError = null;
      this.readmeContent = "";
      try {
        const response = await this.apiFetch("/api/v1/help/readme");
        if (!response || typeof response.content !== "string") {
          throw new Error("Risposta della guida non valida.");
        }
        this.readmeContent = response.content;
      } catch (err) {
        this.readmeError = `Guida non disponibile: ${err.message}`;
      } finally {
        this.readmeLoading = false;
      }
    },

    closeHelp() {
      this.helpOpen = false;
      const returnFocus = this.helpReturnFocus;
      this.helpReturnFocus = null;
      if (returnFocus?.isConnected) returnFocus.focus();
    },

    async loadArtifactText(pageResultId, artifactType) {
      this.activeTextTab = artifactType;
      this.loadingArtifactText = true;
      try {
        const text = await this.apiFetch(
          `/api/v1/artifacts/${pageResultId}/${artifactType}?source=current`
        );
        this.artifactLines = String(text || "").split(/\r?\n/);
      } catch (err) {
        this.artifactLines = [`[Errore caricamento artefatto: ${err.message}]`];
      } finally {
        this.loadingArtifactText = false;
      }
    },

    async approveBaseline(row) {
      if (
        !confirm(
          `Confermi di voler promuovere lo stato di "${row.page_url}" (${row.language}) come baseline della lingua statica (${this.scanDetail?.site_static_language})?`
        )
      ) {
        return;
      }
      this.approvingBaseline = true;
      try {
        const res = await this.apiFetch(`/api/v1/scans/pages/${row.id}/approve-baseline`, {
          method: "POST",
        });
        this.notify(res.message, "success");
        this.artifactCacheBuster = Date.now();
        await this.fetchScanDetailData(this.scanDetail.id);
      } catch (err) {
        this.notify(err.message, "error");
      } finally {
        this.approvingBaseline = false;
      }
    },

    verdictBadgeClass(verdict) {
      switch (verdict) {
        case "CLEAN":
        case "COHERENT":
          return "bg-emerald-50 text-emerald-700 border-emerald-200";
        case "WARNING":
        case "SUSPICIOUS":
          return "bg-amber-50 text-amber-800 border-amber-300";
        case "ALERT":
        case "FAILED":
        case "DEFACED":
          return "bg-rose-50 text-rose-700 border-rose-300";
        case "RUNNING":
          return "bg-sky-50 text-sky-700 border-sky-200";
        default:
          return "bg-slate-100 text-slate-600 border-slate-200";
      }
    },

    securityPolicyLabel(policy) {
      return {
        disabled: "Disabilitato",
        evidence_only: "Tutte le evidenze",
        severe_only_llm: "Solo evidenze gravi con LLM",
        autonomous: "Autonomo",
        autonomous_evidence_only: "Autonomo - solo evidenze gravi",
      }[policy] || policy;
    },

    scanRandomLanguageCount(scan) {
      const staticLanguage = scan?.site_static_language || scan?.static_language;
      const pageResults = Array.isArray(scan?.page_results) ? scan.page_results : null;
      const capturedLanguages = pageResults?.length
        ? pageResults.map((result) => result.language)
        : scan?.languages_used;
      if (Array.isArray(capturedLanguages) && capturedLanguages.length > 0 && staticLanguage) {
        return new Set(
          capturedLanguages.filter((language) => language && language !== staticLanguage)
        ).size;
      }
      const configuredCount = scan?.random_languages_count;
      return configuredCount !== null && configuredCount !== undefined && configuredCount !== "" &&
        Number.isInteger(Number(configuredCount)) && Number(configuredCount) >= 0
        ? Number(configuredCount)
        : "N/D";
    },

    scanUniqueParameterCount(scan, field, includeDirect = false) {
      const pageResults = scan?.page_results;
      if (!Array.isArray(pageResults) || pageResults.length === 0) return "N/D";

      const uniqueValues = new Set();
      let hasDirectValue = false;
      for (const result of pageResults) {
        const value = result?.[field];
        if (value === null || value === undefined) {
          if (includeDirect) hasDirectValue = true;
          continue;
        }
        if (typeof value !== "string") continue;
        const normalized = value.trim();
        const isUnknownAgent = !includeDirect && normalized.toUpperCase() === "N/D";
        if (!normalized || isUnknownAgent) {
          if (!normalized && includeDirect) hasDirectValue = true;
          continue;
        }
        uniqueValues.add(normalized);
      }

      const count = uniqueValues.size + (hasDirectValue ? 1 : 0);
      return count > 0 ? count : "N/D";
    },

    scanUniqueAgentCount(scan) {
      return this.scanUniqueParameterCount(scan, "simulated_agent");
    },

    scanUniqueRefererCount(scan) {
      return this.scanUniqueParameterCount(scan, "simulated_referer", true);
    },

    scanRandomLanguagesPreview(scan, maxN = 5) {
      const staticLanguage = scan?.site_static_language || scan?.static_language;
      const pageResults = Array.isArray(scan?.page_results) ? scan.page_results : null;
      const languages = pageResults?.length
        ? pageResults.map((result) => result.language)
        : scan?.languages_used;
      if (!Array.isArray(languages) || !staticLanguage) return "N/D";

      const randomLanguages = [...new Set(
        languages.filter((language) => language && language !== staticLanguage)
      )];
      if (!randomLanguages.length) return "N/D";

      const limit = Math.max(1, Math.floor(Number(maxN) || 5));
      const preview = randomLanguages.slice(0, limit).join(", ");
      const remaining = randomLanguages.length - limit;
      return remaining > 0 ? `${preview} +${remaining} altre` : preview;
    },

    isFirstPageResult(row) {
      return this.pageSimulationSummaries.get(row.page_url)?.firstResultId === row.id;
    },

    pageSimulationSummary(row) {
      return this.pageSimulationSummaries.get(row.page_url)?.text ||
        "Agent usati (N/D): N/D · Referer usati (N/D): N/D";
    },

    buildPageSimulationSummaries(pageResults) {
      const groups = new Map();
      for (const result of pageResults) {
        let group = groups.get(result.page_url);
        if (!group) {
          group = { firstResultId: result.id, agents: new Set(), referers: new Set() };
          groups.set(result.page_url, group);
        }
        if (typeof result.simulated_agent === "string" && result.simulated_agent.length > 0) {
          group.agents.add(result.simulated_agent);
        }
        if (typeof result.simulated_referer === "string") {
          group.referers.add(result.simulated_referer || "Diretto");
        }
      }

      for (const group of groups.values()) {
        const agents = [...group.agents];
        const referers = [...group.referers];
        group.text =
          `Agent usati (${agents.length || "N/D"}): ${agents.join(" | ") || "N/D"} · ` +
          `Referer usati (${referers.length || "N/D"}): ${referers.join(" | ") || "N/D"}`;
      }
      return groups;
    },

    diffLineClass(line) {
      if (line.startsWith("+++") || line.startsWith("---")) {
        return "text-slate-500 font-semibold";
      }
      if (line.startsWith("+")) {
        return "diff-line-add";
      }
      if (line.startsWith("-")) {
        return "diff-line-del";
      }
      if (line.startsWith("@@")) {
        return "diff-line-hunk";
      }
      return "diff-line-ctx";
    },

    formatDateTime(isoString) {
      if (!isoString) return "Mai";
      const normalized = isoString.endsWith("Z") ? isoString : `${isoString}Z`;
      const date = new Date(normalized);
      if (Number.isNaN(date.getTime())) return isoString;
      return date.toLocaleString("it-IT", {
        day: "2-digit",
        month: "2-digit",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    },

    formatDuration(startIso, endIso) {
      if (!startIso) return "-";
      const start = new Date(startIso.endsWith("Z") ? startIso : `${startIso}Z`).getTime();
      const end = endIso
        ? new Date(endIso.endsWith("Z") ? endIso : `${endIso}Z`).getTime()
        : Date.now();
      const seconds = Math.max(0, Math.round((end - start) / 1000));
      if (seconds < 60) return `${seconds}s`;
      const mins = Math.floor(seconds / 60);
      const rem = seconds % 60;
      return `${mins}m ${rem}s`;
    },
  };
}