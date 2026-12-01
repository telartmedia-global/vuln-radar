/* VulnRadar dashboard — vanilla JS, no build step. */
(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const body = document.body;
  const REFRESH_MS = Math.max(30, parseInt(body.dataset.refresh || "60", 10)) * 1000;
  const KEV_ENABLED = body.dataset.kev === "1";
  const NOTIFY_ENABLED = body.dataset.notify !== "0";

  const state = {
    view: "stream",
    q: "",
    severity: "",
    feedId: null,
    kev: false,
    tag: "",
    since: 168,
    sort: "newest",
    page: 1,
    perPage: 25,
    items: [],
    total: 0,
    hasMore: false,
    loading: false,
    feeds: [],
    tags: [],
    overview: null,
    kevPage: 1,
    kevRows: [],
    kevTotal: 0,
    kevHasMore: false,
    kevQ: "",
    kevRansom: false,
    kevRecent: false,
    editingFeed: null,
    pendingDelete: null,
    channels: [],
    channelStats: null,
    channelsLoaded: false,
    editingChannel: null,
    pendingChannelDelete: null,
    channelLogs: {},
    openChannelLogs: {},
    tagTarget: null,
    tagAction: "add",
    streamReq: 0,
    kevReq: 0,
    refreshing: false,
  };

  const el = {
    sidebar: $("#sidebar"),
    backdrop: $("#backdrop"),
    menuBtn: $("#menuBtn"),
    sidebarClose: $("#sidebarClose"),
    viewLabel: $("#viewLabel"),
    search: $("#searchInput"),
    severitySeg: $("#severitySeg"),
    kevOnly: $("#kevOnly"),
    sinceSelect: $("#sinceSelect"),
    sortSelect: $("#sortSelect"),
    exportBtn: $("#exportBtn"),
    streamList: $("#streamList"),
    loadMoreBtn: $("#loadMoreBtn"),
    streamCount: $("#streamCount"),
    rangeSummary: $("#rangeSummary"),
    activeFilters: $("#activeFilters"),
    sourceFilters: $("#sourceFilters"),
    sourceSection: $("#sourceSection"),
    sourcesBody: $("#sourcesBody"),
    stats: $("#stats"),
    offlineBanner: $("#offlineBanner"),
    feedDialog: $("#feedDialog"),
    feedForm: $("#feedForm"),
    feedDialogTitle: $("#feedDialogTitle"),
    feedDialogEyebrow: $("#feedDialogEyebrow"),
    feedSubmit: $("#feedSubmit"),
    feedName: $("#feedName"),
    feedUrl: $("#feedUrl"),
    feedCategory: $("#feedCategory"),
    feedInterval: $("#feedInterval"),
    feedEnabled: $("#feedEnabled"),
    previewBtn: $("#previewBtn"),
    previewResult: $("#previewResult"),
    confirmDialog: $("#confirmDialog"),
    confirmText: $("#confirmText"),
    confirmOk: $("#confirmOk"),
    toasts: $("#toasts"),
    kevBody: $("#kevBody"),
    kevSearch: $("#kevSearch"),
    kevRansom: $("#kevRansomFilter"),
    kevRecent: $("#kevRecentFilter"),
    kevMoreBtn: $("#kevMoreBtn"),
    kevCount: $("#kevCount"),
    kevSyncBtn: $("#kevSyncBtn"),
    kevSyncNote: $("#kevSyncNote"),
    livePill: $("#livePill"),
    liveDot: $("#liveDot"),
    liveLabel: $("#liveLabel"),
    lastRefresh: $("#lastRefresh"),
    workerDot: $("#workerDot"),
    workerLabel: $("#workerLabel"),
    pipelineIngest: $("#pipelineIngest"),
    pipelineKev: $("#pipelineKev"),
    pipeline24h: $("#pipeline24h"),
    tagSelect: $("#tagSelect"),
    bulkTagBtn: $("#bulkTagBtn"),
    tagDialog: $("#tagDialog"),
    tagForm: $("#tagForm"),
    tagDialogTitle: $("#tagDialogTitle"),
    tagDialogEyebrow: $("#tagDialogEyebrow"),
    tagScope: $("#tagScope"),
    tagActionSeg: $("#tagActionSeg"),
    tagInput: $("#tagInput"),
    tagInputWrap: $("#tagInputWrap"),
    tagCountHint: $("#tagCountHint"),
    tagSubmit: $("#tagSubmit"),
    tagSuggestions: $("#tagSuggestions"),
    channelList: $("#channelList"),
    addChannelBtn: $("#addChannelBtn"),
    notifyBanner: $("#notifyBanner"),
    channelDialog: $("#channelDialog"),
    channelForm: $("#channelForm"),
    channelDialogTitle: $("#channelDialogTitle"),
    channelDialogEyebrow: $("#channelDialogEyebrow"),
    channelSubmit: $("#channelSubmit"),
    channelName: $("#channelName"),
    channelKind: $("#channelKind"),
    channelSeverity: $("#channelSeverity"),
    channelBatch: $("#channelBatch"),
    channelBackfillWrap: $("#channelBackfillWrap"),
    channelBackfill: $("#channelBackfill"),
    channelEnabled: $("#channelEnabled"),
    channelKev: $("#channelKev"),
    channelTags: $("#channelTags"),
    emailTo: $("#emailTo"),
    emailFrom: $("#emailFrom"),
    emailSmtpHost: $("#emailSmtpHost"),
    emailSmtpPort: $("#emailSmtpPort"),
    emailSmtpUser: $("#emailSmtpUser"),
    emailSmtpPassword: $("#emailSmtpPassword"),
    emailStarttls: $("#emailStarttls"),
    webhookUrl: $("#webhookUrl"),
    webhookSecret: $("#webhookSecret"),
    slackUrl: $("#slackUrl"),
    slackChannel: $("#slackChannel"),
    slackUsername: $("#slackUsername"),
    telegramToken: $("#telegramToken"),
    telegramChat: $("#telegramChat"),
    telegramThread: $("#telegramThread"),
    channelConfirmDialog: $("#channelConfirmDialog"),
    channelConfirmText: $("#channelConfirmText"),
    channelConfirmOk: $("#channelConfirmOk"),
  };

  const VIEW_LABELS = {
    stream: ["THREAT INTEL", "Signal stream"],
    sources: ["INGEST PLANE", "Sources"],
    kev: ["KNOWN EXPLOITED", "KEV catalog"],
    channels: ["DELIVERY PLANE", "Notifications"],
  };

  const CHANNEL_KINDS = {
    email: { label: "EMAIL", icon: "i-bell", cls: "kind-email" },
    webhook: { label: "WEBHOOK", icon: "i-send", cls: "kind-webhook" },
    slack: { label: "SLACK", icon: "i-bell", cls: "kind-slack" },
    telegram: { label: "TELEGRAM", icon: "i-send", cls: "kind-telegram" },
  };

  const HEALTH = {
    ok: ["Sehat", "dot-ok"],
    error: ["Error", "dot-error"],
    stale: ["Stale", "dot-stale"],
    paused: ["Nonaktif", "dot-paused"],
    never: ["Belum poll", "dot-never"],
  };

  const SEV_LABEL = {
    critical: "CRITICAL",
    high: "HIGH",
    medium: "MEDIUM",
    low: "LOW",
    info: "INFO",
  };

  const SINCE_LABEL = { 24: "24 jam", 168: "7 hari", 720: "30 hari", 0: "semua waktu" };

  /* ------------------------------------------------------------------ */
  /* Utilities                                                          */
  /* ------------------------------------------------------------------ */

  function esc(value) {
    return String(value === null || value === undefined ? "" : value).replace(
      /[&<>"']/g,
      (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch])
    );
  }

  function fmt(n) {
    return Number(n || 0).toLocaleString("id-ID");
  }

  function parseDate(value) {
    if (!value) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function relTime(value) {
    const date = parseDate(value);
    if (!date) return "—";
    const seconds = Math.floor((Date.now() - date.getTime()) / 1000);
    if (seconds < 45) return "baru";
    if (seconds < 3600) return Math.floor(seconds / 60) + " mnt";
    if (seconds < 86400) return Math.floor(seconds / 3600) + " jam";
    if (seconds < 86400 * 7) return Math.floor(seconds / 86400) + " hr";
    return date.toLocaleDateString("id-ID", { day: "2-digit", month: "short" });
  }

  function absTime(value) {
    const date = parseDate(value);
    if (!date) return "—";
    return date.toLocaleString("id-ID", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function dateOnly(value) {
    const date = parseDate(value);
    if (!date) return "—";
    return date.toLocaleDateString("id-ID", { day: "2-digit", month: "short", year: "numeric" });
  }

  function debounce(fn, delay) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), delay);
    };
  }

  function errorMessage(error) {
    const detail = error && error.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((item) => {
          const where = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
          return (where ? where + ": " : "") + (item.msg || "tidak valid");
        })
        .join("; ");
    }
    return (error && error.message) || "Terjadi kesalahan";
  }

  function toast(title, text, type) {
    const node = document.createElement("div");
    node.className = "toast" + (type ? " is-" + type : "");
    node.innerHTML =
      '<div class="toast-title">' +
      esc(title) +
      "</div>" +
      (text ? '<div class="toast-text">' + esc(text) + "</div>" : "");
    const remove = () => {
      node.style.opacity = "0";
      node.style.transform = "translateY(4px)";
      setTimeout(() => node.remove(), 180);
    };
    node.addEventListener("click", remove);
    el.toasts.appendChild(node);
    setTimeout(remove, 6500);
  }

  async function api(path, options) {
    const opts = Object.assign({ headers: {} }, options || {});
    opts.headers = Object.assign({ Accept: "application/json" }, opts.headers);
    if (opts.body && typeof opts.body !== "string") {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const response = await fetch(path, opts);
    if (response.status === 204) return null;
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = null;
    }
    if (!response.ok) {
      throw { status: response.status, detail: data && data.detail, message: "HTTP " + response.status };
    }
    return data;
  }

  function setBusy(button, busy, busyLabel) {
    if (!button) return;
    if (busy) {
      if (!button.dataset.originalHtml) button.dataset.originalHtml = button.innerHTML;
      button.disabled = true;
      button.setAttribute("aria-busy", "true");
      if (busyLabel) button.textContent = busyLabel;
    } else {
      button.disabled = false;
      button.removeAttribute("aria-busy");
      if (button.dataset.originalHtml) {
        button.innerHTML = button.dataset.originalHtml;
        delete button.dataset.originalHtml;
      }
    }
  }

  /* ------------------------------------------------------------------ */
  /* Overview + feeds                                                   */
  /* ------------------------------------------------------------------ */

  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      state.overview = data;
      renderOverview(data);
    } catch (error) {
      console.warn("overview", error);
    }
  }

  function renderOverview(data) {
    $("#statTotal").textContent = fmt(data.items_total);
    $("#stat24h").textContent = fmt(data.items_24h);
    $("#stat24hNote").textContent =
      data.severity_24h.critical + data.severity_24h.high + " critical/high";
    $("#statCritHigh").textContent = fmt(data.critical_high_24h);
    $("#statKev").textContent = fmt(data.kev_items);
    $("#statKevNote").textContent = fmt(data.kev_catalog) + " CVE di katalog";
    $("#statFeeds").textContent = fmt(data.feeds_ok) + "/" + fmt(data.feeds_enabled);
    $("#statFeedsNote").textContent =
      data.feeds_error > 0 ? data.feeds_error + " sumber error" : "semua sumber normal";
    $("#navStreamCount").textContent = fmt(data.items_total);
    $("#navSourceCount").textContent = fmt(data.feeds_total);
    $("#navKevCount").textContent = fmt(data.kev_catalog);
    $("#navChannelCount").textContent = fmt(data.channels_total || 0);
    $("#kevStatTotal").textContent = fmt(data.kev_catalog);
    $("#kevStatRansom").textContent = fmt(data.kev_ransomware);
    $("#kevStatMatched").textContent = fmt(data.kev_items);
    if (data.kev_last_sync) el.kevSyncNote.textContent = "KEV sync " + relTime(data.kev_last_sync);

    el.pipelineIngest.textContent = relTime(data.last_ingest_at);
    el.pipelineKev.textContent = data.kev_last_sync ? relTime(data.kev_last_sync) : "—";
    el.pipeline24h.textContent = fmt(data.items_24h);

    const online = !!data.worker_online;
    el.workerDot.className = "dot " + (online ? "dot-ok" : "dot-error");
    el.workerLabel.textContent = online ? "Pipeline online" : "Worker ingest offline";
    el.liveDot.className = "dot " + (online ? "dot-live" : "dot-error");
    el.liveLabel.textContent = online ? "LIVE" : "OFFLINE";
    el.livePill.classList.toggle("is-offline", !online);
    el.livePill.title = online
      ? "Worker heartbeat " + relTime(data.worker_heartbeat)
      : "Worker tidak mengirim heartbeat";

    if (el.offlineBanner) {
      el.offlineBanner.hidden = online;
      if (!online) {
        el.offlineBanner.querySelector("span").textContent = data.worker_heartbeat
          ? "Worker ingest tidak aktif. Heartbeat terakhir " + relTime(data.worker_heartbeat) + " lalu."
          : "Worker ingest belum pernah terhubung. Jalankan service worker pada compose.";
      }
    }
  }

  async function loadFeeds(silent) {
    try {
      const data = await api("/api/feeds");
      state.feeds = data.feeds || [];
      renderFeeds();
    } catch (error) {
      if (!silent) toast("Gagal memuat sumber", errorMessage(error), "error");
    }
  }

  function renderFeeds() {
    const feeds = state.feeds;
    const totalItems = feeds.reduce((sum, feed) => sum + feed.item_count, 0);
    const counts = { ok: 0, error: 0, stale: 0, paused: 0, never: 0 };
    feeds.forEach((feed) => {
      counts[feed.health] = (counts[feed.health] || 0) + 1;
    });
    const enabled = feeds.filter((feed) => feed.enabled).length;

    $("#sideFeedHealth").textContent = counts.ok + "/" + feeds.length + " ok";
    $("#sumOk").textContent = counts.ok;
    $("#sumError").textContent = counts.error;
    $("#sumPaused").textContent = counts.paused;
    $("#sumNever").textContent = counts.never;
    const staleEl = $("#sumStale");
    if (staleEl) staleEl.textContent = counts.stale;
    $("#navSourceCount").textContent = String(feeds.length);
    $("#navStreamCount").textContent = fmt((state.overview && state.overview.items_total) || totalItems);

    const sorted = feeds.slice().sort((a, b) => b.item_count - a.item_count || a.name.localeCompare(b.name));
    const allActive = state.feedId === null;
    const scrollTop = el.sourceFilters.scrollTop;
    let html =
      '<button class="source-filter all' +
      (allActive ? " is-active" : "") +
      '" data-feed-id="all" type="button">' +
      '<span class="dot dot-idle"></span><span class="sf-name">Semua sumber</span>' +
      '<span class="sf-count">' +
      fmt(totalItems) +
      "</span></button>";
    html += sorted
      .map((feed) => {
        const meta = HEALTH[feed.health] || HEALTH.never;
        return (
          '<button class="source-filter' +
          (state.feedId === feed.id ? " is-active" : "") +
          '" data-feed-id="' +
          feed.id +
          '" type="button" title="' +
          esc(feed.name + " · " + meta[0]) +
          '">' +
          '<span class="dot ' +
          meta[1] +
          '"></span>' +
          '<span class="sf-name">' +
          esc(feed.name) +
          "</span>" +
          '<span class="sf-count">' +
          fmt(feed.item_count) +
          "</span></button>"
        );
      })
      .join("");
    el.sourceFilters.innerHTML = html;
    el.sourceFilters.scrollTop = scrollTop;
    renderSourcesTable();
  }

  function renderSourcesTable() {
    const feeds = state.feeds;
    if (!feeds.length) {
      el.sourcesBody.innerHTML =
        '<tr><td colspan="6"><div class="table-empty">Belum ada sumber. Tambahkan feed RSS/Atom pertama Anda.</div></td></tr>';
      return;
    }
    el.sourcesBody.innerHTML = feeds
      .map((feed) => {
        const meta = HEALTH[feed.health] || HEALTH.never;
        const interval = Math.max(1, Math.round(feed.poll_interval / 60));
        let sub = "";
        if (feed.health === "error" && feed.last_error) {
          sub = '<div class="status-sub is-error" title="' + esc(feed.last_error) + '">' + esc(feed.last_error) + "</div>";
        } else if (feed.last_success_at) {
          sub = '<div class="status-sub">terakhir ' + relTime(feed.last_success_at) + "</div>";
        } else if (!feed.enabled) {
          sub = '<div class="status-sub">polling dimatikan</div>';
        } else {
          sub = '<div class="status-sub">menunggu worker</div>';
        }
        return (
          "<tr>" +
          '<td class="src-cell"><div class="src-name">' +
          esc(feed.name) +
          (feed.refresh_requested ? ' <span class="cat-tag">queued</span>' : "") +
          '</div><span class="src-url" title="' +
          esc(feed.url) +
          '">' +
          esc(feed.url) +
          "</span></td>" +
          '<td><span class="cat-tag">' +
          esc(feed.category) +
          "</span></td>" +
          '<td class="status-cell"><div class="status-line"><span class="dot ' +
          meta[1] +
          '"></span>' +
          meta[0] +
          "</div>" +
          sub +
          "</td>" +
          '<td class="num">' +
          fmt(feed.item_count) +
          "</td>" +
          '<td class="kev-date">' +
          interval +
          " mnt</td>" +
          '<td class="actions-cell"><div class="row-actions">' +
          '<label class="switch" title="Aktif/nonaktifkan polling"><input type="checkbox" data-toggle-feed="' +
          feed.id +
          '"' +
          (feed.enabled ? " checked" : "") +
          ' aria-label="Aktifkan polling ' +
          esc(feed.name) +
          '"><span class="switch-track"></span></label>' +
          '<button class="icon-btn" data-fetch-feed="' +
          feed.id +
          '" title="Polling sekarang" aria-label="Polling sekarang"><svg class="ico"><use href="#i-refresh"/></svg></button>' +
          '<button class="icon-btn" data-edit-feed="' +
          feed.id +
          '" title="Ubah sumber" aria-label="Ubah sumber"><svg class="ico"><use href="#i-edit"/></svg></button>' +
          '<button class="icon-btn danger" data-delete-feed="' +
          feed.id +
          '" title="Hapus sumber" aria-label="Hapus sumber"><svg class="ico"><use href="#i-trash"/></svg></button>' +
          "</div></td>" +
          "</tr>"
        );
      })
      .join("");
  }

  /* ------------------------------------------------------------------ */
  /* Stream                                                             */
  /* ------------------------------------------------------------------ */

  function itemParams(page) {
    const params = new URLSearchParams();
    if (state.q) params.set("q", state.q);
    if (state.severity) params.set("severity", state.severity);
    if (state.feedId) params.set("feed_id", String(state.feedId));
    if (state.kev) params.set("kev", "true");
    if (state.tag) params.set("tag", state.tag);
    if (state.since > 0) params.set("since_hours", String(state.since));
    params.set("sort", state.sort);
    params.set("page", String(page));
    params.set("per_page", String(state.perPage));
    return params.toString();
  }

  async function loadStream(options) {
    const opts = options || {};
    const reset = !!opts.reset;
    if (!reset && state.loading) return;
    state.q = el.search.value.trim();
    const req = ++state.streamReq;
    const page = reset ? 1 : state.page + 1;
    state.loading = true;
    if (reset && !opts.silent) renderStreamSkeleton();
    el.loadMoreBtn.disabled = true;
    try {
      const data = await api("/api/items?" + itemParams(page));
      if (req !== state.streamReq) return;
      state.page = page;
      state.total = data.total;
      state.hasMore = data.has_more;
      state.items = reset ? data.items : state.items.concat(data.items);
      renderStream();
      updateActiveFilters();
      updateRangeSummary();
    } catch (error) {
      if (req !== state.streamReq) return;
      if (reset && !opts.silent) renderStreamError(errorMessage(error));
      if (!opts.silent) toast("Gagal memuat stream", errorMessage(error), "error");
    } finally {
      if (req === state.streamReq) {
        state.loading = false;
        el.loadMoreBtn.disabled = false;
      }
    }
  }

  function renderStreamSkeleton() {
    el.streamList.innerHTML =
      '<div class="skeleton card"></div><div class="skeleton card"></div><div class="skeleton card"></div><div class="skeleton card"></div>';
    el.streamCount.textContent = "";
    el.loadMoreBtn.hidden = true;
  }

  function renderStreamError(message) {
    el.streamList.innerHTML =
      '<div class="empty-state">' +
      '<svg class="empty-ico"><use href="#i-alert"/></svg>' +
      "<h3>Stream tidak dapat dimuat</h3><p>" +
      esc(message) +
      '</p><div class="empty-actions"><button class="btn ghost" data-empty="retry">Coba lagi</button></div></div>';
    el.streamCount.textContent = "";
    el.loadMoreBtn.hidden = true;
  }

  function renderStream() {
    if (!state.items.length) {
      el.streamList.innerHTML =
        '<div class="empty-state">' +
        '<svg class="empty-ico"><use href="#i-radar-lg"/></svg>' +
        "<h3>Tidak ada sinyal pada filter ini</h3>" +
        "<p>Perluas rentang waktu, hapus filter, atau jalankan sync untuk menarik feed terbaru.</p>" +
        '<div class="empty-actions">' +
        '<button class="btn ghost" data-empty="reset">Reset filter</button>' +
        '<button class="btn primary" data-empty="sync">Sync semua</button>' +
        "</div></div>";
      el.streamCount.textContent = "";
      el.loadMoreBtn.hidden = true;
      return;
    }
    el.streamList.innerHTML = state.items.map(renderItem).join("");
    el.streamCount.textContent = "Menampilkan " + fmt(state.items.length) + " dari " + fmt(state.total) + " item";
    el.loadMoreBtn.hidden = !state.hasMore;
  }

  function renderItem(item) {
    const sev = SEV_LABEL[item.severity] ? item.severity : "info";
    const summary = item.summary ? '<p class="item-summary">' + esc(item.summary) + "</p>" : "";
    const cves = (item.cves || []).slice(0, 7);
    const extra = (item.cves || []).length - cves.length;
    const chips =
      cves
        .map(
          (cve) =>
            '<button class="cve-chip" type="button" data-cve="' +
            esc(cve) +
            '" title="Filter stream untuk ' +
            esc(cve) +
            '">' +
            esc(cve) +
            "</button>"
        )
        .join("") + (extra > 0 ? '<span class="author-tag">+' + extra + " CVE</span>" : "");
    const kev = item.is_kev
      ? '<span class="kev-tag" title="Ada di CISA KEV"><svg class="ico"><use href="#i-warning"/></svg>KEV</span>'
      : "";
    const cvss =
      item.cvss_score !== null && item.cvss_score !== undefined
        ? '<span class="cvss-tag">CVSS ' + Number(item.cvss_score).toFixed(1) + "</span>"
        : "";
    const author = item.author ? '<span class="author-tag">' + esc(item.author) + "</span>" : "";
    const tagChips = (item.tags || [])
      .map(
        (tag) =>
          '<button class="tag-chip" type="button" data-tag="' +
          esc(tag) +
          '" title="Filter label ' +
          esc(tag) +
          '">' +
          esc(tag) +
          "</button>"
      )
      .join("");
    const time = item.published_at || item.fetched_at;
    const title = item.link
      ? '<a href="' +
        esc(item.link) +
        '" target="_blank" rel="noopener noreferrer">' +
        esc(item.title) +
        '<svg class="ico" aria-hidden="true"><use href="#i-external"/></svg></a>'
      : esc(item.title);
    const source = item.feed
      ? '<button class="src-link" type="button" data-source="' +
        item.feed.id +
        '" title="Filter sumber">' +
        esc(item.feed.name) +
        "</button>"
      : "";
    return (
      '<article class="item sev-' +
      sev +
      '" data-item="' +
      item.id +
      '">' +
      '<div class="item-rail" aria-hidden="true"></div>' +
      '<div class="item-body">' +
      '<div class="item-meta">' +
      '<span class="sev-tag">' +
      SEV_LABEL[sev] +
      "</span>" +
      source +
      '<span class="meta-sep"></span>' +
      '<time datetime="' +
      esc(time || "") +
      '" title="' +
      esc(absTime(time)) +
      '">' +
      relTime(time) +
      "</time>" +
      kev +
      cvss +
      "</div>" +
      '<h3 class="item-title">' +
      title +
      "</h3>" +
      summary +
      '<div class="item-foot">' +
      chips +
      tagChips +
      author +
      '<button class="expand-btn" type="button" data-tag-edit title="Kelola label item"><svg class="ico"><use href="#i-tag"/></svg><span>label</span></button>' +
      (summary
        ? '<button class="expand-btn" type="button" data-expand aria-expanded="false"><span>rinci</span><svg class="ico"><use href="#i-chevron"/></svg></button>'
        : "") +
      "</div></div></article>"
    );
  }

  function updateRangeSummary() {
    if (state.q || state.tag) {
      const parts = [];
      if (state.q) parts.push("pencarian");
      if (state.tag) parts.push("label #" + state.tag);
      el.rangeSummary.textContent = parts.join(" · ") + " · " + fmt(state.total) + " hasil";
      return;
    }
    const source =
      state.feedId !== null
        ? (state.feeds.find((feed) => feed.id === state.feedId) || {}).name || "sumber"
        : fmt(state.feeds.length) + " sumber";
    el.rangeSummary.textContent = SINCE_LABEL[state.since] + " · " + fmt(state.total) + " item · " + source;
  }

  function updateActiveFilters() {
    const chips = [];
    const close =
      '<button type="button" aria-label="Hapus filter" data-clear="%s"><svg class="ico"><use href="#i-close"/></svg></button>';
    if (state.q) {
      chips.push(
        '<span class="filter-chip">Cari <b>' + esc(state.q) + "</b>" + close.replace("%s", "q") + "</span>"
      );
    }
    if (state.severity) {
      chips.push(
        '<span class="filter-chip">Severity <b>' +
          esc(SEV_LABEL[state.severity]) +
          "</b>" +
          close.replace("%s", "severity") +
          "</span>"
      );
    }
    if (state.feedId !== null) {
      const feed = state.feeds.find((entry) => entry.id === state.feedId);
      chips.push(
        '<span class="filter-chip">Sumber <b>' +
          esc(feed ? feed.name : "unknown") +
          "</b>" +
          close.replace("%s", "feed") +
          "</span>"
      );
    }
    if (state.kev) {
      chips.push('<span class="filter-chip">KEV only ' + close.replace("%s", "kev") + "</span>");
    }
    if (state.tag) {
      chips.push(
        '<span class="filter-chip">Label <b>#' +
          esc(state.tag) +
          "</b>" +
          close.replace("%s", "tag") +
          "</span>"
      );
    }
    if (state.since !== 168) {
      chips.push(
        '<span class="filter-chip">Rentang <b>' +
          esc(SINCE_LABEL[state.since]) +
          "</b>" +
          close.replace("%s", "since") +
          "</span>"
      );
    }
    el.activeFilters.innerHTML = chips.join("");
  }

  function resetFilters() {
    state.q = "";
    state.severity = "";
    state.feedId = null;
    state.kev = false;
    state.tag = "";
    state.since = 168;
    el.search.value = "";
    el.kevOnly.checked = false;
    el.tagSelect.value = "";
    el.sinceSelect.value = "168";
    $$(".seg-btn", el.severitySeg).forEach((btn) => btn.classList.toggle("is-active", !btn.dataset.severity));
    renderFeeds();
    loadStream({ reset: true });
  }

  function applyCve(cve) {
    state.q = cve;
    state.severity = "";
    state.feedId = null;
    state.kev = false;
    state.tag = "";
    state.since = 0;
    el.search.value = cve;
    el.kevOnly.checked = false;
    el.tagSelect.value = "";
    el.sinceSelect.value = "0";
    $$(".seg-btn", el.severitySeg).forEach((btn) => btn.classList.toggle("is-active", !btn.dataset.severity));
    renderFeeds();
    setView("stream");
    loadStream({ reset: true });
  }

  function applyTag(tag) {
    state.tag = tag || "";
    el.tagSelect.value = state.tags.some((entry) => entry.name === state.tag) ? state.tag : "";
    if (state.view !== "stream") setView("stream");
    loadStream({ reset: true });
  }

  async function syncAll() {
    el.refreshBtn.disabled = true;
    try {
      await api("/api/feeds/fetch-all", { method: "POST" });
      toast("Sync dijadwalkan", "Worker akan mem-poll semua sumber aktif dalam siklus berikutnya.", "success");
      setTimeout(() => {
        loadFeeds(true);
        loadOverview();
      }, 2500);
    } catch (error) {
      toast("Gagal menjadwalkan sync", errorMessage(error), "error");
    } finally {
      el.refreshBtn.disabled = false;
    }
  }

  function exportCsv() {
    const params = new URLSearchParams(itemParams(1));
    params.delete("page");
    params.delete("per_page");
    window.location.href = "/api/export.csv?" + params.toString();
  }

  /* ------------------------------------------------------------------ */
  /* KEV                                                                */
  /* ------------------------------------------------------------------ */

  function kevParams(page) {
    const params = new URLSearchParams();
    if (state.kevQ) params.set("q", state.kevQ);
    if (state.kevRansom) params.set("ransomware", "true");
    if (state.kevRecent) params.set("recent", "true");
    params.set("page", String(page));
    params.set("per_page", "50");
    return params.toString();
  }

  async function loadKev(options) {
    const opts = options || {};
    const reset = !!opts.reset;
    if (!reset && state.kevLoading) return;
    const req = ++state.kevReq;
    const page = reset ? 1 : state.kevPage + 1;
    state.kevLoading = true;
    if (reset) {
      el.kevBody.innerHTML =
        '<tr><td colspan="6"><div class="table-empty">Memuat katalog…</div></td></tr>';
    }
    try {
      const data = await api("/api/kev?" + kevParams(page));
      if (req !== state.kevReq) return;
      state.kevPage = page;
      state.kevTotal = data.total;
      state.kevHasMore = data.has_more;
      state.kevRows = reset ? data.items : state.kevRows.concat(data.items);
      renderKev(data.stats);
    } catch (error) {
      if (req !== state.kevReq) return;
      el.kevBody.innerHTML =
        '<tr><td colspan="6"><div class="table-empty">Gagal memuat katalog: ' + esc(errorMessage(error)) + "</div></td></tr>";
    } finally {
      if (req === state.kevReq) state.kevLoading = false;
    }
  }

  function renderKev(stats) {
    if (!state.kevRows.length) {
      el.kevBody.innerHTML =
        '<tr><td colspan="6"><div class="table-empty">Tidak ada entri KEV pada filter ini.</div></td></tr>';
      el.kevCount.textContent = "";
      el.kevMoreBtn.hidden = true;
    } else {
      el.kevBody.innerHTML = state.kevRows
        .map((row, index) => {
          return (
            '<tr class="kev-row" data-kev-row="' +
            index +
            '" aria-expanded="false">' +
            '<td><button class="kev-cve" type="button" data-cve="' +
            esc(row.cve_id) +
            '">' +
            esc(row.cve_id) +
            "</button></td>" +
            '<td><span class="kev-vendor">' +
            esc(row.vendor || "—") +
            '</span><span class="kev-product">' +
            esc(row.product || "") +
            "</span></td>" +
            '<td><div class="kev-name">' +
            esc(row.name || "") +
            (row.known_ransomware
              ? ' <span class="ransom-tag"><svg class="ico"><use href="#i-warning"/></svg>ransom</span>'
              : "") +
            "</div></td>" +
            '<td class="kev-date">' +
            dateOnly(row.date_added) +
            "</td>" +
            '<td class="kev-date">' +
            dateOnly(row.due_date) +
            "</td>" +
            '<td><svg class="ico chev"><use href="#i-chevron"/></svg></td>' +
            "</tr>" +
            '<tr class="kev-detail-row" hidden><td colspan="6"><div class="kev-detail">' +
            "<div><h4>Deskripsi</h4><p>" +
            esc(row.description || "—") +
            "</p></div>" +
            "<div><h4>Tindakan wajib</h4><p>" +
            esc(row.required_action || "—") +
            "</p></div>" +
            '<div class="span-2"><h4>Referensi</h4><p><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV catalog</a> · <a href="#" data-cve="' +
            esc(row.cve_id) +
            '">Cari item terkait di stream</a></p></div>' +
            "</div></td></tr>"
          );
        })
        .join("");
      el.kevCount.textContent = "Menampilkan " + fmt(state.kevRows.length) + " dari " + fmt(state.kevTotal) + " CVE";
      el.kevMoreBtn.hidden = !state.kevHasMore;
    }
    if (stats) {
      $("#kevStatTotal").textContent = fmt(stats.catalog_total);
      $("#kevStatRansom").textContent = fmt(stats.ransomware_total);
      $("#kevStatRecent").textContent = fmt(stats.recent_total);
      el.kevSyncNote.textContent = stats.last_sync ? "KEV sync " + relTime(stats.last_sync) : "Katalog belum disinkronkan";
      el.kevSyncNote.classList.toggle("is-error", !!stats.last_error);
      if (stats.last_error) el.kevSyncNote.title = stats.last_error;
    }
  }

  async function syncKev() {
    if (!KEV_ENABLED) {
      toast("KEV nonaktif", "Aktifkan KEV_ENABLED=true pada environment.", "error");
      return;
    }
    setBusy(el.kevSyncBtn, true, "Sync…");
    try {
      const result = await api("/api/kev/sync", { method: "POST" });
      toast(
        "Katalog KEV diperbarui",
        fmt(result.total) + " CVE · " + fmt(result.marked_items) + " item stream ditandai.",
        "success"
      );
      await Promise.all([loadOverview(), loadKev({ reset: true })]);
    } catch (error) {
      toast("Sync KEV gagal", errorMessage(error), "error");
    } finally {
      setBusy(el.kevSyncBtn, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* Labels                                                             */
  /* ------------------------------------------------------------------ */

  function splitTags(value) {
    return String(value || "")
      .split(/[,;\n]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  function normalizeTag(value) {
    return String(value || "")
      .trim()
      .toLowerCase()
      .replace(/\s+/g, "-")
      .replace(/[^a-z0-9._:-]+/g, "-")
      .replace(/-{2,}/g, "-")
      .replace(/^[-._:]+|[-._:]+$/g, "")
      .slice(0, 48);
  }

  function currentFilterPayload() {
    return {
      q: state.q || null,
      severity: state.severity || null,
      feed_id: state.feedId,
      kev: state.kev ? true : null,
      tag: state.tag || null,
      since_hours: state.since,
    };
  }

  function filterDescription() {
    const parts = [];
    if (state.q) parts.push('cari "' + state.q + '"');
    if (state.severity) parts.push("severity " + SEV_LABEL[state.severity]);
    if (state.feedId !== null) {
      const feed = state.feeds.find((entry) => entry.id === state.feedId);
      parts.push("sumber " + (feed ? feed.name : "terpilih"));
    }
    if (state.kev) parts.push("KEV only");
    if (state.tag) parts.push("label #" + state.tag);
    if (state.since !== 0) parts.push(SINCE_LABEL[state.since]);
    return parts.length ? parts.join(" · ") : "semua item";
  }

  async function loadTags(silent) {
    try {
      const data = await api("/api/tags");
      state.tags = data.tags || [];
      renderTagOptions();
    } catch (error) {
      if (!silent) console.warn("tags", error);
    }
  }

  function renderTagOptions() {
    const current = state.tag;
    const options = state.tags
      .map(
        (tag) =>
          '<option value="' +
          esc(tag.name) +
          '">' +
          esc(tag.name) +
          " (" +
          fmt(tag.item_count) +
          ")</option>"
      )
      .join("");
    el.tagSelect.innerHTML = '<option value="">Semua label</option>' + options;
    el.tagSelect.value = state.tags.some((tag) => tag.name === current) ? current : "";
    if (!el.tagSelect.value && current) state.tag = "";
    el.tagSuggestions.innerHTML = state.tags
      .map((tag) => '<option value="' + esc(tag.name) + '"></option>')
      .join("");
  }

  function openTagDialog(target) {
    state.tagTarget = target || null;
    state.tagAction = "add";
    el.tagForm.reset();
    el.tagInput.value = "";
    renderTagDialog();
    if (!el.tagDialog.open) el.tagDialog.showModal();
    setTimeout(() => el.tagInput.focus(), 60);
  }

  function renderTagDialog() {
    const itemMode = !!state.tagTarget;
    el.tagDialogEyebrow.textContent = itemMode ? "LABEL ITEM" : "LABEL MASSAL";
    el.tagDialogTitle.textContent = itemMode ? "Kelola label item" : "Label hasil filter";
    if (itemMode) {
      const current = state.tagTarget.current || [];
      el.tagScope.innerHTML =
        "Item: <b>" +
        esc(state.tagTarget.title) +
        "</b><br>Label saat ini: " +
        (current.length
          ? current.map((tag) => "#" + esc(tag)).join(" ")
          : '<span class="muted">belum ada</span>');
      el.tagCountHint.textContent = "Perubahan hanya berlaku untuk item ini.";
    } else {
      el.tagScope.innerHTML =
        "Berlaku untuk <b>" +
        fmt(state.total) +
        " item</b> pada filter aktif.<br>" +
        esc(filterDescription());
      el.tagCountHint.textContent =
        "Seluruh hasil filter diproses, bukan hanya item yang terlihat di layar.";
    }
    selectTagAction(state.tagAction);
  }

  function closeTagDialog() {
    if (el.tagDialog.open) el.tagDialog.close();
  }

  function selectTagAction(action) {
    state.tagAction = action;
    $$(".seg-btn", el.tagActionSeg).forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.tagAction === action);
    });
    el.tagInputWrap.hidden = action === "clear";
    el.tagSubmit.textContent =
      action === "clear" ? "Bersihkan label" : action === "remove" ? "Hapus label" : "Tambah label";
  }

  async function submitTags(event) {
    event.preventDefault();
    const action = state.tagAction;
    const tags = splitTags(el.tagInput.value);
    if (action !== "clear" && !tags.length) {
      toast("Label kosong", "Isi minimal satu label terlebih dahulu.", "error");
      return;
    }
    setBusy(el.tagSubmit, true, "Menerapkan…");
    try {
      if (state.tagTarget) {
        const current = state.tagTarget.current || [];
        let next = current.slice();
        if (action === "add") {
          tags.forEach((raw) => {
            const tag = normalizeTag(raw);
            if (tag && next.indexOf(tag) === -1) next.push(tag);
          });
        } else if (action === "remove") {
          const drop = {};
          tags.forEach((raw) => {
            drop[normalizeTag(raw)] = true;
          });
          next = next.filter((tag) => !drop[tag]);
        } else {
          next = [];
        }
        const updated = await api("/api/items/" + state.tagTarget.ids[0] + "/tags", {
          method: "PUT",
          body: { tags: next },
        });
        state.tagTarget.current = updated.tags || [];
        toast(
          "Label diperbarui",
          (updated.tags || []).length ? (updated.tags || []).map((tag) => "#" + tag).join(" ") : "Semua label dihapus",
          "success"
        );
      } else {
        const result = await api("/api/tags/bulk", {
          method: "POST",
          body: Object.assign({ action: action, tags: tags }, currentFilterPayload()),
        });
        toast(
          "Label diterapkan",
          fmt(result.changed) + " perubahan pada " + fmt(result.matched) + " item.",
          "success"
        );
      }
      closeTagDialog();
      await Promise.all([loadTags(true), loadOverview(), loadStream({ reset: true, silent: true })]);
      if (state.view === "channels") loadChannels(true);
    } catch (error) {
      toast("Gagal menerapkan label", errorMessage(error), "error");
    } finally {
      setBusy(el.tagSubmit, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* Notification channels                                              */
  /* ------------------------------------------------------------------ */

  async function loadChannels(silent) {
    try {
      const data = await api("/api/channels");
      state.channels = data.channels || [];
      state.channelStats = data.stats || {};
      state.channelsLoaded = true;
      renderChannels();
    } catch (error) {
      state.channels = [];
      state.channelStats = null;
      renderChannels(errorMessage(error));
      if (!silent) toast("Gagal memuat channel", errorMessage(error), "error");
    }
  }

  function channelTarget(channel) {
    const config = channel.config || {};
    if (channel.kind === "email") {
      const to = config.to || [];
      return to.length ? to.join(", ") : "penerima belum diset";
    }
    if (channel.kind === "webhook") return config.url || "URL belum diset";
    if (channel.kind === "slack") {
      return config.channel ? config.channel + " · Slack webhook" : "Slack incoming webhook";
    }
    return (
      "chat " +
      (config.chat_id || "—") +
      (config.message_thread_id ? " · thread " + config.message_thread_id : "")
    );
  }

  function renderChannels(errorText) {
    el.notifyBanner.hidden = NOTIFY_ENABLED;
    const stats = state.channelStats || {};
    $("#chStatEnabled").textContent = fmt(stats.enabled) + "/" + fmt(stats.total);
    $("#chStatEnabledNote").textContent = fmt((stats.total || 0) - (stats.enabled || 0)) + " nonaktif";
    $("#chStatPending").textContent = fmt(stats.pending);
    $("#chStatSent").textContent = fmt(stats.sent_24h);
    $("#chStatError").textContent = fmt(stats.error);

    if (errorText) {
      el.channelList.innerHTML =
        '<div class="empty-state">' +
        '<svg class="empty-ico"><use href="#i-alert"/></svg>' +
        "<h3>Channel tidak dapat dimuat</h3><p>" +
        esc(errorText) +
        '</p><div class="empty-actions"><button class="btn ghost" data-retry-channels> Coba lagi</button></div></div>';
      return;
    }
    if (!state.channels.length) {
      el.channelList.innerHTML =
        '<div class="empty-state">' +
        '<svg class="empty-ico"><use href="#i-bell"/></svg>' +
        "<h3>Belum ada channel notifikasi</h3>" +
        "<p>Hubungkan email, webhook, Slack, atau Telegram agar tim langsung menerima item yang relevan.</p>" +
        '<div class="empty-actions"><button class="btn primary" data-add-channel>Tambah channel</button></div></div>';
      return;
    }
    el.channelList.innerHTML = state.channels.map(renderChannelCard).join("");
  }

  function renderChannelCard(channel) {
    const meta = CHANNEL_KINDS[channel.kind] || CHANNEL_KINDS.webhook;
    const sev = SEV_LABEL[channel.min_severity] || "INFO";
    const tags = channel.tags || [];
    const filters =
      '<span class="cat-tag">≥ ' +
      sev +
      "</span>" +
      (channel.kev_only
        ? '<span class="kev-tag"><svg class="ico"><use href="#i-warning"/></svg>KEV</span>'
        : "") +
      tags
        .map(
          (tag) =>
            '<button class="tag-chip" type="button" data-tag="' +
            esc(tag) +
            '" title="Filter stream untuk label ' +
            esc(tag) +
            '">' +
            esc(tag) +
            "</button>"
        )
        .join("") +
      (!tags.length ? '<span class="author-tag">semua label</span>' : "");

    const metaBits = [
      "<span><b>" + fmt(channel.pending) + "</b> antre</span>",
      "<span>batch <b>" + fmt(channel.batch_size) + "</b></span>",
    ];
    if (channel.last_sent_at) metaBits.push("<span>kirim <b>" + relTime(channel.last_sent_at) + "</b></span>");
    if (channel.next_attempt_at) metaBits.push("<span>retry <b>" + relTime(channel.next_attempt_at) + "</b></span>");
    if (channel.consecutive_failures) {
      metaBits.push("<span><b>" + fmt(channel.consecutive_failures) + "</b> gagal</span>");
    }

    const logsOpen = !!state.openChannelLogs[channel.id];
    let logsHtml = "";
    if (logsOpen) {
      const logs = state.channelLogs[channel.id];
      logsHtml =
        '<div class="channel-logs">' +
        (logs === undefined
          ? '<span class="log-empty">Memuat riwayat…</span>'
          : logs.length
          ? logs
              .slice(0, 8)
              .map(
                (log) =>
                  '<div class="log-row"><span class="log-status ' +
                  esc(log.status) +
                  '">' +
                  esc(log.status) +
                  '</span><span class="log-detail" title="' +
                  esc(log.detail || "") +
                  '">' +
                  fmt(log.item_count) +
                  " item · " +
                  esc(log.detail || "—") +
                  "</span><span>" +
                  relTime(log.created_at) +
                  "</span></div>"
              )
              .join("")
          : '<span class="log-empty">Belum ada pengiriman.</span>') +
        "</div>";
    }

    return (
      '<article class="channel-card' +
      (channel.enabled ? "" : " is-disabled") +
      '" data-channel="' +
      channel.id +
      '">' +
      '<div class="channel-head">' +
      '<span class="kind-badge ' +
      meta.cls +
      '"><svg class="ico" aria-hidden="true"><use href="#' +
      meta.icon +
      '"/></svg></span>' +
      '<div class="channel-title"><div class="channel-name">' +
      esc(channel.name) +
      '</div><span class="channel-kind">' +
      meta.label +
      "</span></div>" +
      '<div class="channel-head-actions">' +
      '<label class="switch" title="Aktif/nonaktifkan channel"><input type="checkbox" data-toggle-channel="' +
      channel.id +
      '"' +
      (channel.enabled ? " checked" : "") +
      ' aria-label="Aktifkan ' +
      esc(channel.name) +
      '"><span class="switch-track"></span></label>' +
      "</div></div>" +
      '<div class="channel-body">' +
      '<div class="channel-target" title="' +
      esc(channelTarget(channel)) +
      '">' +
      esc(channelTarget(channel)) +
      "</div>" +
      '<div class="channel-filter-row">' +
      filters +
      "</div>" +
      '<div class="channel-meta">' +
      metaBits.join("") +
      "</div>" +
      (channel.last_error
        ? '<div class="channel-error" title="' + esc(channel.last_error) + '">' + esc(channel.last_error) + "</div>"
        : "") +
      "</div>" +
      '<div class="channel-foot">' +
      '<button class="btn ghost" type="button" data-test-channel="' +
      channel.id +
      '"><svg class="ico"><use href="#i-send"/></svg>Tes</button>' +
      '<button class="btn ghost" type="button" data-logs-channel="' +
      channel.id +
      '"><svg class="ico"><use href="#i-history"/></svg>Riwayat</button>' +
      '<span class="spacer"></span>' +
      '<button class="icon-btn" type="button" data-edit-channel="' +
      channel.id +
      '" title="Ubah channel" aria-label="Ubah channel"><svg class="ico"><use href="#i-edit"/></svg></button>' +
      '<button class="icon-btn danger" type="button" data-delete-channel="' +
      channel.id +
      '" title="Hapus channel" aria-label="Hapus channel"><svg class="ico"><use href="#i-trash"/></svg></button>' +
      "</div>" +
      logsHtml +
      "</article>"
    );
  }

  async function toggleChannel(id, enabled) {
    try {
      await api("/api/channels/" + id, { method: "PATCH", body: { enabled: enabled } });
      toast(enabled ? "Channel diaktifkan" : "Channel dijeda", "", "success");
      await Promise.all([loadChannels(true), loadOverview()]);
    } catch (error) {
      toast("Gagal mengubah channel", errorMessage(error), "error");
      loadChannels(true);
    }
  }

  async function testChannel(id, button) {
    setBusy(button, true, "Kirim…");
    try {
      const result = await api("/api/channels/" + id + "/test", { method: "POST" });
      toast("Pesan tes terkirim", fmt(result.sent) + " item dikirim.", "success");
      state.channelLogs[id] = undefined;
      await loadChannels(true);
    } catch (error) {
      toast("Pesan tes gagal", errorMessage(error), "error");
    } finally {
      setBusy(button, false);
    }
  }

  async function toggleChannelLogs(id) {
    if (state.openChannelLogs[id]) {
      state.openChannelLogs[id] = false;
      renderChannels();
      return;
    }
    state.openChannelLogs[id] = true;
    renderChannels();
    try {
      const data = await api("/api/channels/" + id + "/logs");
      state.channelLogs[id] = data.logs || [];
    } catch (error) {
      state.channelLogs[id] = [];
      toast("Gagal memuat riwayat", errorMessage(error), "error");
    }
    renderChannels();
  }

  function syncChannelKindFields() {
    const kind = el.channelKind.value;
    $$(".channel-config", el.channelDialog).forEach((group) => {
      group.hidden = group.dataset.kind !== kind;
    });
  }

  function openChannelDialog(channel) {
    state.editingChannel = channel || null;
    el.channelForm.reset();
    el.channelKind.value = "webhook";
    el.channelSeverity.value = "info";
    el.channelBatch.value = "15";
    el.channelEnabled.checked = true;
    el.channelKev.checked = false;
    el.channelBackfillWrap.hidden = !!channel;
    if (channel) {
      const config = channel.config || {};
      el.channelName.value = channel.name;
      el.channelKind.value = channel.kind;
      el.channelSeverity.value = channel.min_severity;
      el.channelBatch.value = channel.batch_size;
      el.channelEnabled.checked = !!channel.enabled;
      el.channelKev.checked = !!channel.kev_only;
      el.channelTags.value = (channel.tags || []).join(", ");
      if (channel.kind === "email") {
        el.emailTo.value = (config.to || []).join(", ");
        el.emailFrom.value = config.from_address || "";
        el.emailSmtpHost.value = config.smtp_host || "";
        el.emailSmtpPort.value = config.smtp_port || 587;
        el.emailSmtpUser.value = config.smtp_user || "";
        el.emailStarttls.checked = config.use_starttls !== false;
      } else if (channel.kind === "webhook") {
        el.webhookUrl.value = config.url || "";
      } else if (channel.kind === "slack") {
        el.slackChannel.value = config.channel || "";
        el.slackUsername.value = config.username || "";
      } else if (channel.kind === "telegram") {
        el.telegramChat.value = config.chat_id || "";
        el.telegramThread.value = config.message_thread_id || "";
      }
      el.channelDialogEyebrow.textContent = "UBAH CHANNEL";
      el.channelDialogTitle.textContent = "Ubah channel";
      el.channelSubmit.textContent = "Simpan perubahan";
    } else {
      el.channelDialogEyebrow.textContent = "CHANNEL BARU";
      el.channelDialogTitle.textContent = "Tambah channel";
      el.channelSubmit.textContent = "Simpan channel";
    }
    syncChannelKindFields();
    if (!el.channelDialog.open) el.channelDialog.showModal();
    setTimeout(() => el.channelName.focus(), 60);
  }

  function closeChannelDialog() {
    if (el.channelDialog.open) el.channelDialog.close();
  }

  function channelPayload() {
    const kind = el.channelKind.value;
    const config = {};
    if (kind === "email") {
      config.to = splitTags(el.emailTo.value);
      config.from_address = el.emailFrom.value.trim();
      config.smtp_host = el.emailSmtpHost.value.trim();
      config.smtp_port = Number(el.emailSmtpPort.value) || 587;
      config.smtp_user = el.emailSmtpUser.value.trim();
      config.use_starttls = el.emailStarttls.checked;
      const password = el.emailSmtpPassword.value.trim();
      if (password) config.smtp_password = password;
    } else if (kind === "webhook") {
      config.url = el.webhookUrl.value.trim();
      const secret = el.webhookSecret.value.trim();
      if (secret) config.secret = secret;
    } else if (kind === "slack") {
      const url = el.slackUrl.value.trim();
      if (url) config.webhook_url = url;
      config.channel = el.slackChannel.value.trim();
      config.username = el.slackUsername.value.trim();
    } else if (kind === "telegram") {
      const token = el.telegramToken.value.trim();
      if (token) config.bot_token = token;
      config.chat_id = el.telegramChat.value.trim();
      const thread = el.telegramThread.value.trim();
      if (thread) config.message_thread_id = Number(thread);
    }
    return {
      name: el.channelName.value.trim(),
      kind: kind,
      enabled: el.channelEnabled.checked,
      min_severity: el.channelSeverity.value,
      kev_only: el.channelKev.checked,
      batch_size: Number(el.channelBatch.value) || 15,
      tags: splitTags(el.channelTags.value),
      config: config,
    };
  }

  async function submitChannel(event) {
    event.preventDefault();
    if (!el.channelForm.checkValidity()) {
      el.channelForm.reportValidity();
      return;
    }
    const payload = channelPayload();
    if (!state.editingChannel) {
      payload.backfill_hours = Number(el.channelBackfill.value) || 0;
    }
    setBusy(el.channelSubmit, true, state.editingChannel ? "Menyimpan…" : "Menambahkan…");
    try {
      if (state.editingChannel) {
        await api("/api/channels/" + state.editingChannel.id, { method: "PATCH", body: payload });
        toast("Channel diperbarui", payload.name, "success");
      } else {
        await api("/api/channels", { method: "POST", body: payload });
        toast("Channel ditambahkan", "Worker akan mengirim item baru pada siklus berikutnya.", "success");
      }
      closeChannelDialog();
      await Promise.all([loadChannels(), loadTags(true), loadOverview()]);
    } catch (error) {
      toast("Gagal menyimpan channel", errorMessage(error), "error");
    } finally {
      setBusy(el.channelSubmit, false);
    }
  }

  function askDeleteChannel(channel) {
    state.pendingChannelDelete = channel;
    el.channelConfirmText.textContent =
      'Channel "' + channel.name + '" beserta riwayat pengirimannya akan dihapus.';
    if (!el.channelConfirmDialog.open) el.channelConfirmDialog.showModal();
  }

  async function doDeleteChannel() {
    const channel = state.pendingChannelDelete;
    if (!channel) return;
    setBusy(el.channelConfirmOk, true, "Menghapus…");
    try {
      await api("/api/channels/" + channel.id, { method: "DELETE" });
      toast("Channel dihapus", channel.name, "success");
      state.pendingChannelDelete = null;
      if (el.channelConfirmDialog.open) el.channelConfirmDialog.close();
      await Promise.all([loadChannels(), loadOverview()]);
    } catch (error) {
      toast("Gagal menghapus channel", errorMessage(error), "error");
    } finally {
      setBusy(el.channelConfirmOk, false);
    }
  }

  /* ------------------------------------------------------------------ */
  /* Source dialog actions                                              */
  /* ------------------------------------------------------------------ */

  function openFeedDialog(feed) {
    state.editingFeed = feed || null;
    el.feedForm.reset();
    el.previewResult.hidden = true;
    el.previewResult.innerHTML = "";
    el.feedEnabled.checked = true;
    if (feed) {
      el.feedName.value = feed.name;
      el.feedUrl.value = feed.url;
      el.feedCategory.value = feed.category;
      el.feedInterval.value = Math.round(feed.poll_interval / 60);
      el.feedEnabled.checked = !!feed.enabled;
      el.feedDialogEyebrow.textContent = "UBAH SUMBER";
      el.feedDialogTitle.textContent = "Ubah feed";
      el.feedSubmit.textContent = "Simpan perubahan";
    } else {
      el.feedCategory.value = "vendor";
      el.feedInterval.value = "30";
      el.feedDialogEyebrow.textContent = "SUMBER BARU";
      el.feedDialogTitle.textContent = "Tambah feed";
      el.feedSubmit.textContent = "Simpan sumber";
    }
    if (!el.feedDialog.open) el.feedDialog.showModal();
    setTimeout(() => el.feedName.focus(), 60);
  }

  function closeFeedDialog() {
    if (el.feedDialog.open) el.feedDialog.close();
  }

  async function submitFeed(event) {
    event.preventDefault();
    if (!el.feedForm.checkValidity()) {
      el.feedForm.reportValidity();
      return;
    }
    const payload = {
      name: el.feedName.value.trim(),
      url: el.feedUrl.value.trim(),
      category: el.feedCategory.value,
      interval_minutes: Number(el.feedInterval.value),
      enabled: el.feedEnabled.checked,
    };
    setBusy(el.feedSubmit, true, state.editingFeed ? "Menyimpan…" : "Menambahkan…");
    try {
      if (state.editingFeed) {
        await api("/api/feeds/" + state.editingFeed.id, { method: "PATCH", body: payload });
        toast("Sumber diperbarui", payload.name, "success");
      } else {
        await api("/api/feeds", { method: "POST", body: payload });
        toast("Sumber ditambahkan", "Polling pertama akan berjalan dalam siklus worker berikutnya.", "success");
      }
      closeFeedDialog();
      await Promise.all([loadFeeds(), loadOverview()]);
    } catch (error) {
      toast("Gagal menyimpan sumber", errorMessage(error), "error");
    } finally {
      setBusy(el.feedSubmit, false);
    }
  }

  async function previewFeed() {
    const url = el.feedUrl.value.trim();
    el.previewResult.hidden = false;
    if (!url) {
      el.previewResult.innerHTML = '<span class="bad">Isi URL feed terlebih dahulu.</span>';
      return;
    }
    setBusy(el.previewBtn, true, "Menguji…");
    el.previewResult.innerHTML = "Menghubungi feed…";
    try {
      const data = await api("/api/feeds/preview", { method: "POST", body: { url } });
      const samples = (data.sample || [])
        .map((entry) => "<li>" + esc(entry.title) + "</li>")
        .join("");
      el.previewResult.innerHTML =
        '<span class="ok">Feed valid.</span> <strong>' +
        esc(data.title) +
        "</strong> · " +
        fmt(data.entry_count) +
        " entri · " +
        esc(data.format) +
        (samples ? "<ul>" + samples + "</ul>" : "");
      if (!el.feedName.value.trim() && data.title) el.feedName.value = data.title.slice(0, 200);
    } catch (error) {
      el.previewResult.innerHTML = '<span class="bad">' + esc(errorMessage(error)) + "</span>";
    } finally {
      setBusy(el.previewBtn, false);
    }
  }

  function askDelete(feed) {
    state.pendingDelete = feed;
    el.confirmText.textContent =
      'Semua item yang sudah dikumpulkan dari "' + feed.name + '" akan ikut dihapus. Tindakan ini tidak dapat dibatalkan.';
    if (!el.confirmDialog.open) el.confirmDialog.showModal();
  }

  async function doDelete() {
    const feed = state.pendingDelete;
    if (!feed) return;
    setBusy(el.confirmOk, true, "Menghapus…");
    try {
      await api("/api/feeds/" + feed.id, { method: "DELETE" });
      toast("Sumber dihapus", feed.name, "success");
      if (state.feedId === feed.id) {
        state.feedId = null;
        loadStream({ reset: true });
      }
      state.pendingDelete = null;
      if (el.confirmDialog.open) el.confirmDialog.close();
      await Promise.all([loadFeeds(), loadOverview()]);
    } catch (error) {
      toast("Gagal menghapus sumber", errorMessage(error), "error");
    } finally {
      setBusy(el.confirmOk, false);
    }
  }

  async function toggleFeed(id, enabled) {
    try {
      await api("/api/feeds/" + id, { method: "PATCH", body: { enabled: enabled } });
      toast(enabled ? "Polling diaktifkan" : "Polling dijeda", "", "success");
      await Promise.all([loadFeeds(true), loadOverview()]);
    } catch (error) {
      toast("Gagal mengubah status", errorMessage(error), "error");
      await loadFeeds(true);
    }
  }

  async function fetchFeedNow(id) {
    try {
      await api("/api/feeds/" + id + "/fetch", { method: "POST" });
      toast("Polling dijadwalkan", "Menunggu siklus worker berikutnya.", "success");
      setTimeout(() => loadFeeds(true), 3000);
    } catch (error) {
      toast("Gagal menjadwalkan polling", errorMessage(error), "error");
    }
  }

  /* ------------------------------------------------------------------ */
  /* Navigation + dialogs                                               */
  /* ------------------------------------------------------------------ */

  function setView(view) {
    if (!VIEW_LABELS[view]) view = "stream";
    state.view = view;
    $$(".nav-item").forEach((btn) => btn.classList.toggle("is-active", btn.dataset.view === view));
    $$(".view").forEach((section) => {
      section.hidden = section.id !== "view-" + view;
    });
    el.viewLabel.textContent = VIEW_LABELS[view][0];
    closeSidebar();
    history.replaceState(null, "", "#" + view);
    if (view === "sources") loadFeeds();
    if (view === "kev") {
      if (!state.kevRows.length) loadKev({ reset: true });
      else renderKev();
    }
    if (view === "channels") {
      loadChannels();
      loadTags(true);
    }
    if (view === "stream" && !state.items.length) loadStream({ reset: true });
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  function openSidebar() {
    el.sidebar.classList.add("is-open");
    if (el.backdrop) {
      el.backdrop.hidden = false;
      el.backdrop.classList.add("is-open");
    }
    el.menuBtn.setAttribute("aria-expanded", "true");
  }

  function closeSidebar() {
    el.sidebar.classList.remove("is-open");
    if (el.backdrop) {
      el.backdrop.classList.remove("is-open");
      el.backdrop.hidden = true;
    }
    el.menuBtn.setAttribute("aria-expanded", "false");
  }

  function bindEvents() {
    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => setView(btn.dataset.view));
    });

    el.menuBtn.addEventListener("click", openSidebar);
    el.sidebarClose.addEventListener("click", closeSidebar);
    if (el.backdrop) el.backdrop.addEventListener("click", closeSidebar);

    el.search.addEventListener(
      "input",
      debounce(() => {
        state.q = el.search.value.trim();
        loadStream({ reset: true });
      }, 320)
    );

    el.severitySeg.addEventListener("click", (event) => {
      const btn = event.target.closest(".seg-btn");
      if (!btn) return;
      const value = btn.dataset.severity;
      state.severity = state.severity === value ? "" : value;
      $$(".seg-btn", el.severitySeg).forEach((item) => {
        item.classList.toggle("is-active", item.dataset.severity === state.severity || (!state.severity && !item.dataset.severity));
      });
      loadStream({ reset: true });
    });

    el.kevOnly.addEventListener("change", () => {
      state.kev = el.kevOnly.checked;
      loadStream({ reset: true });
    });
    el.sinceSelect.addEventListener("change", () => {
      state.since = Number(el.sinceSelect.value);
      loadStream({ reset: true });
    });
    el.sortSelect.addEventListener("change", () => {
      state.sort = el.sortSelect.value;
      loadStream({ reset: true });
    });
    el.tagSelect.addEventListener("change", () => {
      state.tag = el.tagSelect.value;
      loadStream({ reset: true });
    });
    el.bulkTagBtn.addEventListener("click", () => openTagDialog(null));
    el.loadMoreBtn.addEventListener("click", () => loadStream({}));
    el.exportBtn.addEventListener("click", exportCsv);
    $("#refreshBtn").addEventListener("click", syncAll);
    $("#addFeedBtn").addEventListener("click", () => openFeedDialog(null));
    $("#addFeedBtn2").addEventListener("click", () => openFeedDialog(null));
    el.kevSyncBtn.addEventListener("click", syncKev);
    el.kevMoreBtn.addEventListener("click", () => loadKev({}));

    el.sourceFilters.addEventListener("click", (event) => {
      const btn = event.target.closest(".source-filter");
      if (!btn) return;
      const value = btn.dataset.feedId;
      state.feedId = value === "all" ? null : Number(value);
      renderFeeds();
      if (state.view !== "stream") setView("stream");
      loadStream({ reset: true });
    });

    el.streamList.addEventListener("click", (event) => {
      const tagBtn = event.target.closest("[data-tag]");
      if (tagBtn) {
        event.preventDefault();
        applyTag(tagBtn.dataset.tag);
        return;
      }
      const tagEditBtn = event.target.closest("[data-tag-edit]");
      if (tagEditBtn) {
        const card = tagEditBtn.closest(".item");
        const item = state.items.find((entry) => String(entry.id) === (card && card.dataset.item));
        if (item) {
          openTagDialog({
            ids: [item.id],
            current: (item.tags || []).slice(),
            title: item.title,
          });
        }
        return;
      }
      const cveBtn = event.target.closest("[data-cve]");
      if (cveBtn) {
        event.preventDefault();
        applyCve(cveBtn.dataset.cve);
        return;
      }
      const sourceBtn = event.target.closest("[data-source]");
      if (sourceBtn) {
        state.feedId = Number(sourceBtn.dataset.source);
        renderFeeds();
        loadStream({ reset: true });
        return;
      }
      const expandBtn = event.target.closest("[data-expand]");
      if (expandBtn) {
        const card = expandBtn.closest(".item");
        const expanded = card.classList.toggle("is-expanded");
        expandBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
        expandBtn.querySelector("span").textContent = expanded ? "tutup" : "rinci";
        return;
      }
      const emptyBtn = event.target.closest("[data-empty]");
      if (emptyBtn) {
        const action = emptyBtn.dataset.empty;
        if (action === "reset") resetFilters();
        if (action === "sync") syncAll();
        if (action === "retry") loadStream({ reset: true });
      }
    });

    el.activeFilters.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-clear]");
      if (!btn) return;
      const kind = btn.dataset.clear;
      if (kind === "q") {
        state.q = "";
        el.search.value = "";
      } else if (kind === "severity") {
        state.severity = "";
        $$(".seg-btn", el.severitySeg).forEach((item) => item.classList.toggle("is-active", !item.dataset.severity));
      } else if (kind === "feed") {
        state.feedId = null;
        renderFeeds();
      } else if (kind === "kev") {
        state.kev = false;
        el.kevOnly.checked = false;
      } else if (kind === "tag") {
        state.tag = "";
        el.tagSelect.value = "";
      } else if (kind === "since") {
        state.since = 168;
        el.sinceSelect.value = "168";
      }
      loadStream({ reset: true });
    });

    el.sourcesBody.addEventListener("click", (event) => {
      const editBtn = event.target.closest("[data-edit-feed]");
      if (editBtn) {
        const feed = state.feeds.find((item) => item.id === Number(editBtn.dataset.editFeed));
        if (feed) openFeedDialog(feed);
        return;
      }
      const fetchBtn = event.target.closest("[data-fetch-feed]");
      if (fetchBtn) {
        fetchFeedNow(Number(fetchBtn.dataset.fetchFeed));
        return;
      }
      const deleteBtn = event.target.closest("[data-delete-feed]");
      if (deleteBtn) {
        const feed = state.feeds.find((item) => item.id === Number(deleteBtn.dataset.deleteFeed));
        if (feed) askDelete(feed);
      }
    });
    el.sourcesBody.addEventListener("change", (event) => {
      const toggle = event.target.closest("[data-toggle-feed]");
      if (toggle) toggleFeed(Number(toggle.dataset.toggleFeed), toggle.checked);
    });

    el.kevSearch.addEventListener(
      "input",
      debounce(() => {
        state.kevQ = el.kevSearch.value.trim();
        loadKev({ reset: true });
      }, 320)
    );
    el.kevRansom.addEventListener("change", () => {
      state.kevRansom = el.kevRansom.checked;
      loadKev({ reset: true });
    });
    el.kevRecent.addEventListener("change", () => {
      state.kevRecent = el.kevRecent.checked;
      loadKev({ reset: true });
    });
    el.kevBody.addEventListener("click", (event) => {
      const cveLink = event.target.closest("[data-cve]");
      if (cveLink) {
        if (cveLink.tagName === "A") event.preventDefault();
        applyCve(cveLink.dataset.cve);
        return;
      }
      const row = event.target.closest("[data-kev-row]");
      if (!row) return;
      const detail = row.nextElementSibling;
      if (!detail || !detail.classList.contains("kev-detail-row")) return;
      const isHidden = detail.hidden;
      detail.hidden = !isHidden;
      row.classList.toggle("is-open", isHidden);
      row.setAttribute("aria-expanded", isHidden ? "true" : "false");
    });

    el.channelList.addEventListener("click", (event) => {
      const tagBtn = event.target.closest("[data-tag]");
      if (tagBtn) {
        applyTag(tagBtn.dataset.tag);
        return;
      }
      if (event.target.closest("[data-add-channel]")) {
        openChannelDialog(null);
        return;
      }
      if (event.target.closest("[data-retry-channels]")) {
        loadChannels();
        return;
      }
      const testBtn = event.target.closest("[data-test-channel]");
      if (testBtn) {
        testChannel(Number(testBtn.dataset.testChannel), testBtn);
        return;
      }
      const logsBtn = event.target.closest("[data-logs-channel]");
      if (logsBtn) {
        toggleChannelLogs(Number(logsBtn.dataset.logsChannel));
        return;
      }
      const editBtn = event.target.closest("[data-edit-channel]");
      if (editBtn) {
        const channel = state.channels.find((entry) => entry.id === Number(editBtn.dataset.editChannel));
        if (channel) openChannelDialog(channel);
        return;
      }
      const deleteBtn = event.target.closest("[data-delete-channel]");
      if (deleteBtn) {
        const channel = state.channels.find((entry) => entry.id === Number(deleteBtn.dataset.deleteChannel));
        if (channel) askDeleteChannel(channel);
      }
    });
    el.channelList.addEventListener("change", (event) => {
      const toggle = event.target.closest("[data-toggle-channel]");
      if (toggle) toggleChannel(Number(toggle.dataset.toggleChannel), toggle.checked);
    });
    if (el.addChannelBtn) el.addChannelBtn.addEventListener("click", () => openChannelDialog(null));

    el.tagActionSeg.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-tag-action]");
      if (btn) selectTagAction(btn.dataset.tagAction);
    });
    el.tagForm.addEventListener("submit", submitTags);
    $("#tagDialogClose").addEventListener("click", closeTagDialog);
    $("#tagCancel").addEventListener("click", closeTagDialog);

    el.channelKind.addEventListener("change", syncChannelKindFields);
    el.channelForm.addEventListener("submit", submitChannel);
    $("#channelDialogClose").addEventListener("click", closeChannelDialog);
    $("#channelCancel").addEventListener("click", closeChannelDialog);
    $("#channelConfirmCancel").addEventListener("click", () => {
      state.pendingChannelDelete = null;
      if (el.channelConfirmDialog.open) el.channelConfirmDialog.close();
    });
    el.channelConfirmOk.addEventListener("click", doDeleteChannel);

    $("#feedDialogClose").addEventListener("click", closeFeedDialog);
    $("#feedCancel").addEventListener("click", closeFeedDialog);
    el.feedForm.addEventListener("submit", submitFeed);
    el.previewBtn.addEventListener("click", previewFeed);

    $("#confirmCancel").addEventListener("click", () => {
      state.pendingDelete = null;
      if (el.confirmDialog.open) el.confirmDialog.close();
    });
    el.confirmOk.addEventListener("click", doDelete);

    document.addEventListener("keydown", (event) => {
      const tag = (event.target.tagName || "").toLowerCase();
      const typing = tag === "input" || tag === "textarea" || tag === "select" || event.target.isContentEditable;
      const modalOpen =
        el.feedDialog.open ||
        el.confirmDialog.open ||
        el.tagDialog.open ||
        el.channelDialog.open ||
        el.channelConfirmDialog.open;
      if (event.key === "/" && !typing && !modalOpen) {
        event.preventDefault();
        if (state.view !== "stream") setView("stream");
        el.search.focus();
        el.search.select();
      }
      if (event.key === "Escape" && el.sidebar.classList.contains("is-open")) closeSidebar();
    });
  }

  /* ------------------------------------------------------------------ */
  /* Auto refresh                                                       */
  /* ------------------------------------------------------------------ */

  function startAutoRefresh() {
    if (REFRESH_MS <= 0) return;
    setInterval(async () => {
      if (document.visibilityState !== "visible") return;
      if (
        el.feedDialog.open ||
        el.confirmDialog.open ||
        el.tagDialog.open ||
        el.channelDialog.open ||
        el.channelConfirmDialog.open ||
        state.refreshing
      ) {
        return;
      }
      state.refreshing = true;
      try {
        await Promise.all([loadOverview(), loadFeeds(true), loadTags(true)]);
        if (state.view === "stream" && state.page === 1 && window.scrollY < 140) {
          await loadStream({ reset: true, silent: true });
        }
        if (state.view === "kev" && state.kevPage === 1 && !state.kevQ && !state.kevRansom && !state.kevRecent) {
          await loadKev({ reset: true });
        }
        if (state.view === "channels") {
          await loadChannels(true);
        }
        el.lastRefresh.textContent = new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
      } finally {
        state.refreshing = false;
      }
    }, REFRESH_MS);
  }

  /* ------------------------------------------------------------------ */
  /* Init                                                               */
  /* ------------------------------------------------------------------ */

  async function init() {
    bindEvents();
    el.sinceSelect.value = String(state.since);
    if (!KEV_ENABLED) el.kevSyncBtn.hidden = true;
    const hash = (window.location.hash || "").replace("#", "");
    const initialView = VIEW_LABELS[hash] ? hash : "stream";
    $$(".view").forEach((section) => {
      section.hidden = section.id !== "view-" + initialView;
    });
    state.view = initialView;
    $$(".nav-item").forEach((btn) => btn.classList.toggle("is-active", btn.dataset.view === initialView));
    el.viewLabel.textContent = VIEW_LABELS[initialView][0];

    await Promise.all([loadOverview(), loadFeeds(true), loadTags(true)]);
    if (initialView === "channels") await loadChannels();
    else if (initialView === "kev") await loadKev({ reset: true });
    else await loadStream({ reset: true });

    el.lastRefresh.textContent = new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
    startAutoRefresh();
  }

  init().catch((error) => {
    console.error(error);
    toast("Dashboard gagal dimuat", errorMessage(error), "error");
  });
})();
