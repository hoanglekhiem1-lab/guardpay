(function () {
  "use strict";

  const STATE = {
    token: localStorage.getItem("guardpay_token") || "",
    user: null,
    stats: null,
    purchases: [],
    sites: [],
    cards: [],
    auditLogs: [],
    merchantOrders: [],
    webhookEndpoint: "",
    activeView: "approvals",
    userSse: null,
    merchantSse: null,
    totpTimer: null,
    pendingStepUp: null
  };

  const EVENT_META = {
    purchase_pending:     { label: "Purchase Approval",     badge: "badge-info",    approveText: "Approve Purchase",     rejectText: "Reject Purchase" },
    large_transaction:    { label: "Large Transaction",     badge: "badge-danger",  approveText: "Verify & Approve",     rejectText: "Block Transaction" },
    card_added:           { label: "New Payment Card",      badge: "badge-purple",  approveText: "Confirm Card",         rejectText: "Freeze & Block" },
    subscription_started: { label: "Subscription Started",  badge: "badge-warning", approveText: "Approve Subscription", rejectText: "Cancel Subscription" },
    new_device_login:     { label: "New Device Login",      badge: "badge-danger",  approveText: "Trust Device",         rejectText: "Block & Revoke" },
    account_change:       { label: "Account Change",        badge: "badge-warning", approveText: "Approve Change",       rejectText: "Reject Change" }
  };

  const VIEW_TITLES = {
    approvals: "Approvals & Security Alerts",
    history:   "Transaction & Event History",
    sites:     "Connected Websites & Webhooks",
    cards:     "Monitored Payment Cards",
    security:  "Security, 2FA & Audit Logs",
    simulator: "Merchant Website Simulator"
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtMoney(amount, currency) {
    const val = Number(amount || 0);
    const cur = currency || "USD";
    try {
      return new Intl.NumberFormat("en-US", { style: "currency", currency: cur }).format(val);
    } catch (_) {
      return "$" + val.toFixed(2);
    }
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function shortHash(h) {
    if (!h) return "—";
    return h.length > 16 ? h.slice(0, 10) + "…" + h.slice(-6) : h;
  }

  function toast(message, type) {
    const el = document.createElement("div");
    el.className = "toast " + (type || "success");
    el.textContent = message;
    $("toastStack").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function playAlertChime() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(880, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(1174.66, ctx.currentTime + 0.12);
      gain.gain.setValueAtTime(0.06, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.26);
    } catch (_) {}
  }

  async function api(path, options) {
    const opts = options || {};
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (STATE.token) headers["Authorization"] = "Bearer " + STATE.token;

    const res = await fetch(path, {
      method: opts.method || "GET",
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "Request failed (" + res.status + ")");
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // ==================== AUTH ====================

  function showAuthAlert(msg, type) {
    const el = $("authAlert");
    el.textContent = msg;
    el.className = "alert-inline " + (type || "error");
    el.classList.remove("hidden");
  }

  function clearAuthAlert() {
    $("authAlert").classList.add("hidden");
  }

  function setAuthMode(mode) {
    clearAuthAlert();
    const isLogin = mode === "login";
    $("tabLoginBtn").classList.toggle("active", isLogin);
    $("tabRegisterBtn").classList.toggle("active", !isLogin);
    $("tabLoginBtn").setAttribute("aria-selected", String(isLogin));
    $("tabRegisterBtn").setAttribute("aria-selected", String(!isLogin));
    $("loginForm").classList.toggle("hidden", !isLogin);
    $("registerForm").classList.toggle("hidden", isLogin);
  }

  async function onLoginSuccess(token, user) {
    STATE.token = token;
    STATE.user = user;
    localStorage.setItem("guardpay_token", token);
    $("authScreen").classList.add("hidden");
    $("appShell").classList.remove("hidden");
    await loadDashboard();
    connectSseStreams();
    updatePushPermissionButton();
  }

  function logout() {
    STATE.token = "";
    STATE.user = null;
    localStorage.removeItem("guardpay_token");
    closeSseStreams();
    if (STATE.totpTimer) { clearInterval(STATE.totpTimer); STATE.totpTimer = null; }
    $("pushStack").innerHTML = "";
    $("appShell").classList.add("hidden");
    $("authScreen").classList.remove("hidden");
    $("login2faGroup").classList.add("hidden");
    $("loginTotp").value = "";
  }

  // ==================== DASHBOARD LOADING ====================

  async function loadDashboard() {
    try {
      const data = await api("/api/dashboard");
      STATE.user = data.user;
      STATE.stats = data.stats;
      STATE.purchases = data.purchases || [];
      STATE.sites = data.sites || [];
      STATE.cards = data.cards || [];
      STATE.auditLogs = data.auditLogs || [];
      STATE.merchantOrders = data.merchantOrders || [];
      STATE.webhookEndpoint = data.webhookEndpoint || (window.location.origin + "/api/webhooks/events");
      renderAll();
    } catch (err) {
      if (err.status === 401) {
        logout();
      } else {
        toast(err.message, "error");
      }
    }
  }

  // ==================== REAL-TIME SSE PUSH ====================

  function closeSseStreams() {
    if (STATE.userSse) { STATE.userSse.close(); STATE.userSse = null; }
    if (STATE.merchantSse) { STATE.merchantSse.close(); STATE.merchantSse = null; }
  }

  function connectSseStreams() {
    closeSseStreams();
    if (!STATE.token) return;

    const pill = $("ssePill");
    const statusText = $("sseStatusText");

    const userSse = new EventSource("/api/events/stream?token=" + encodeURIComponent(STATE.token));
    STATE.userSse = userSse;

    userSse.addEventListener("connected", () => {
      pill.classList.remove("disconnected");
      statusText.textContent = "Live Push Active";
    });

    userSse.addEventListener("new_approval_request", (ev) => {
      try {
        const purchase = JSON.parse(ev.data);
        upsertPurchase(purchase);
        renderAll();
        showLivePushPopup(purchase);
        triggerBrowserNotification(purchase);
        playAlertChime();
      } catch (_) {}
    });

    userSse.addEventListener("approval_updated", (ev) => {
      try {
        const purchase = JSON.parse(ev.data);
        upsertPurchase(purchase);
        removePushPopup(purchase.id);
        loadDashboard();
      } catch (_) {}
    });

    userSse.onerror = () => {
      pill.classList.add("disconnected");
      statusText.textContent = "Reconnecting…";
    };

    const merchantSse = new EventSource("/api/merchant-sim/stream");
    STATE.merchantSse = merchantSse;
    merchantSse.addEventListener("order_created", (ev) => {
      try {
        const order = JSON.parse(ev.data);
        upsertMerchantOrder(order);
        renderMerchantOrders();
      } catch (_) {}
    });
    merchantSse.addEventListener("order_updated", (ev) => {
      try {
        const order = JSON.parse(ev.data);
        upsertMerchantOrder(order);
        renderMerchantOrders();
      } catch (_) {}
    });
  }

  function upsertPurchase(p) {
    const idx = STATE.purchases.findIndex((x) => x.id === p.id);
    if (idx >= 0) STATE.purchases[idx] = p;
    else STATE.purchases.unshift(p);
  }

  function upsertMerchantOrder(o) {
    const idx = STATE.merchantOrders.findIndex((x) => x.OrderId === o.OrderId || x.PurchaseId === o.PurchaseId);
    if (idx >= 0) STATE.merchantOrders[idx] = o;
    else STATE.merchantOrders.unshift(o);
  }

  // ==================== PUSH NOTIFICATIONS ====================

  function showLivePushPopup(p) {
    const existing = document.querySelector('[data-push-id="' + p.id + '"]');
    if (existing) existing.remove();

    const meta = EVENT_META[p.event] || EVENT_META.purchase_pending;
    const isHigh = p.riskLevel === "high" || p.requiresStepUp;
    const title = p.amount > 0
      ? p.merchant + " purchase: " + fmtMoney(p.amount, p.currency)
      : p.merchant + " — " + meta.label;

    const card = document.createElement("div");
    card.className = "push-card" + (isHigh ? " high-risk" : "");
    card.setAttribute("data-push-id", p.id);
    card.innerHTML =
      '<div class="push-card-head">' +
        '<span class="badge ' + meta.badge + '">' + esc(meta.label) + '</span>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-dismiss-push="' + esc(p.id) + '" aria-label="Dismiss">✕</button>' +
      '</div>' +
      '<div class="push-card-title">' + esc(title) + '</div>' +
      '<div class="push-card-sub">' + esc(p.description || "Approve this transaction?") + '</div>' +
      '<div class="approval-actions">' +
        '<button type="button" class="btn btn-primary btn-sm" data-decision-id="' + esc(p.id) + '" data-decision="approve">Approve</button>' +
        '<button type="button" class="btn btn-danger-outline btn-sm" data-decision-id="' + esc(p.id) + '" data-decision="reject">Reject</button>' +
      '</div>';

    $("pushStack").prepend(card);
  }

  function removePushPopup(id) {
    const el = document.querySelector('[data-push-id="' + id + '"]');
    if (el) el.remove();
  }

  function updatePushPermissionButton() {
    const btn = $("pushPermBtn");
    if (!("Notification" in window)) {
      btn.textContent = "Push Unavailable";
      btn.disabled = true;
      return;
    }
    if (Notification.permission === "granted") {
      btn.textContent = "Browser Push: Enabled";
      btn.className = "btn btn-secondary btn-sm btn-block";
    } else if (Notification.permission === "denied") {
      btn.textContent = "Browser Push: Blocked";
    } else {
      btn.textContent = "Enable Browser Push";
    }
  }

  async function requestBrowserPush() {
    if (!("Notification" in window)) return;
    const perm = await Notification.requestPermission();
    updatePushPermissionButton();
    if (perm === "granted") {
      toast("Browser push notifications enabled!", "success");
    } else {
      toast("Browser push permission: " + perm, "error");
    }
  }

  function triggerBrowserNotification(p) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    const title = p.amount > 0
      ? p.merchant + " purchase: " + fmtMoney(p.amount, p.currency)
      : "GuardPay Alert: " + p.merchant;
    const n = new Notification(title, {
      body: (p.description || "Approve this transaction?") + " — Click to review in GuardPay.",
      tag: p.id
    });
    n.onclick = () => {
      window.focus();
      switchView("approvals");
      n.close();
    };
  }

  // ==================== APPROVAL EXECUTION & STEP-UP ====================

  async function submitDecision(purchaseId, action, extra) {
    const purchase = STATE.purchases.find((p) => p.id === purchaseId);
    if (action === "approve" && purchase && purchase.requiresStepUp && (!extra || !extra.verificationMethod)) {
      if (STATE.user && STATE.user.totpEnabled) {
        openStepUpModal(purchase, action, "totp_2fa");
        return;
      }
      if (STATE.user && STATE.user.biometricEnabled) {
        openStepUpModal(purchase, action, "biometric");
        return;
      }
    }
    const payload = Object.assign({ purchaseId, action }, extra || {});

    try {
      const res = await api("/api/approvals", { method: "POST", body: payload });
      removePushPopup(purchaseId);
      closeStepUpModal();
      const cb = res.callbackStatus || "Sent";
      toast(
        (action === "approve" ? "Approved & signed! " : "Rejected & blocked! ") +
        "Website callback: " + cb,
        action === "approve" ? "success" : "error"
      );
      await loadDashboard();
    } catch (err) {
      if (err.status === 403 && err.data && err.data.requiresStepUp) {
        openStepUpModal(purchase, action, err.data.stepUpType);
        return;
      }
      if (!$("stepUpModal").classList.contains("hidden")) {
        $("stepUpError").textContent = err.message;
        $("stepUpError").classList.remove("hidden");
      } else {
        toast(err.message, "error");
      }
    }
  }

  async function openStepUpModal(purchase, action, stepUpType) {
    STATE.pendingStepUp = { purchase, action, stepUpType };
    $("stepUpError").classList.add("hidden");
    $("stepUpTotpInput").value = "";

    const isTotp = stepUpType === "totp_2fa";
    $("stepUpTitle").textContent = isTotp ? "2FA Verification Required" : "Biometric Approval Required";
    $("stepUpDesc").textContent = isTotp
      ? "This high-risk request requires your 6-digit TOTP authenticator code before GuardPay signs and sends the approval."
      : "This high-value or sensitive request requires biometric / passkey confirmation before signing.";

    $("stepUpSummary").innerHTML =
      "<strong>" + esc(purchase ? purchase.merchant : "") + "</strong>" +
      "<strong class='tabular' style='color: var(--warning);'>" +
      esc(purchase && purchase.amount > 0 ? fmtMoney(purchase.amount, purchase.currency) : (purchase ? purchase.event : "")) +
      "</strong>";

    $("stepUpTotpBox").classList.toggle("hidden", !isTotp);
    $("stepUpBiometricBox").classList.toggle("hidden", isTotp);
    $("confirmStepUpBtn").textContent = isTotp ? "Verify 2FA & Approve" : "Confirm Biometric & Sign";

    if (isTotp) {
      try {
        const c = await api("/api/security/2fa/current-code");
        $("modalTotpHelper").textContent = c.code;
      } catch (_) {}
    }

    $("stepUpModal").classList.remove("hidden");
    if (isTotp) $("stepUpTotpInput").focus();
  }

  function closeStepUpModal() {
    STATE.pendingStepUp = null;
    $("stepUpModal").classList.add("hidden");
  }

  async function handleConfirmStepUp() {
    if (!STATE.pendingStepUp) return;
    const { purchase, action, stepUpType } = STATE.pendingStepUp;
    if (stepUpType === "totp_2fa") {
      const code = $("stepUpTotpInput").value.trim();
      if (code.length !== 6) {
        $("stepUpError").textContent = "Please enter the 6-digit authenticator code.";
        $("stepUpError").classList.remove("hidden");
        return;
      }
      await submitDecision(purchase.id, action, { totpCode: code, verificationMethod: "totp_2fa" });
    } else {
      await submitDecision(purchase.id, action, { verificationMethod: "biometric_passkey" });
    }
  }

  // ==================== RENDERING ====================

  function renderAll() {
    renderUserChrome();
    renderKpis();
    renderPendingQueue();
    renderRecentActivity();
    renderHistoryTable();
    renderSites();
    renderCards();
    renderSecurityView();
    renderMerchantOrders();
  }

  function renderUserChrome() {
    if (!STATE.user) return;
    const initials = (STATE.user.name || "GP")
      .split(" ")
      .map((w) => w[0])
      .join("")
      .slice(0, 2)
      .toUpperCase();
    $("userAvatar").textContent = initials;
    $("userNameDisplay").textContent = STATE.user.name;
    $("userIdDisplay").textContent = "ID: " + STATE.user.id;

    const pendingCount = STATE.purchases.filter((p) => p.status === "pending").length;
    const badge = $("navPendingBadge");
    badge.textContent = String(pendingCount);
    badge.classList.toggle("hidden", pendingCount === 0);
  }

  function renderKpis() {
    const s = STATE.stats || {};
    const pendingCount = STATE.purchases.filter((p) => p.status === "pending").length;
    $("kpiPending").textContent = String(pendingCount);
    $("kpiApprovedVol").textContent = fmtMoney(s.approvedVolume || 0, "USD");
    $("kpiApprovedCount").textContent = (s.approvedCount || 0) + " authorized transactions";
    $("kpiBlockedVol").textContent = fmtMoney(s.protectedVolume || 0, "USD");
    $("kpiRejectedCount").textContent = (s.rejectedCount || 0) + " rejected requests";

    const integrity = s.auditIntegrity || { valid: true, checkedCount: 0 };
    $("kpiAuditStatus").textContent = integrity.valid ? "Verified ✓" : "Tampered ✕";
    $("kpiAuditStatus").style.color = integrity.valid ? "var(--primary)" : "var(--danger)";
    $("kpiAuditCount").textContent = (integrity.checkedCount || 0) + " hash-chained entries";
  }

  function renderPendingQueue() {
    const pending = STATE.purchases.filter((p) => p.status === "pending");
    $("pendingSummaryPill").textContent = pending.length + " Pending";
    $("pendingSummaryPill").className = "badge " + (pending.length > 0 ? "badge-warning" : "badge-success");

    const wrap = $("pendingQueue");
    if (pending.length === 0) {
      wrap.innerHTML =
        '<div class="empty-state" style="grid-column: 1 / -1;">' +
          '<div class="badge badge-success">All Clear</div>' +
          '<h4>No pending approvals right now</h4>' +
          '<p>Use the Quick Webhook Simulator bar above or the Merchant Simulator to send a real-time purchase or security alert.</p>' +
        '</div>';
      return;
    }

    wrap.innerHTML = pending.map((p) => {
      const meta = EVENT_META[p.event] || EVENT_META.purchase_pending;
      const isHigh = p.riskLevel === "high" || p.requiresStepUp;
      const riskBadge = p.riskLevel === "high"
        ? '<span class="badge badge-danger">High Risk · Step-Up</span>'
        : p.riskLevel === "medium"
          ? '<span class="badge badge-warning">Medium Risk</span>'
          : '<span class="badge badge-success">Standard Risk</span>';

      return (
        '<article class="approval-card' + (isHigh ? ' high-risk' : '') + '">' +
          '<div class="approval-card-top">' +
            '<div>' +
              '<div style="display:flex; gap:6px; flex-wrap:wrap; margin-bottom:8px;">' +
                '<span class="badge ' + meta.badge + '">' + esc(meta.label) + '</span>' +
                riskBadge +
                (p.signatureVerified ? '<span class="badge badge-info">HMAC Signed</span>' : '') +
              '</div>' +
              '<div class="approval-merchant">' + esc(p.merchant) + '</div>' +
              '<div class="approval-desc">' + esc(p.description) + '</div>' +
            '</div>' +
            '<div class="approval-amount">' + (p.amount > 0 ? esc(fmtMoney(p.amount, p.currency)) : 'Alert') + '</div>' +
          '</div>' +
          '<div class="approval-meta">' +
            '<div class="approval-meta-item"><span>Card / Account</span>' + esc((p.cardBrand || "Visa") + " •••• " + (p.cardLast4 || "4242")) + '</div>' +
            '<div class="approval-meta-item"><span>Order / Request ID</span><code class="mono">' + esc(p.id) + '</code></div>' +
            '<div class="approval-meta-item"><span>Device</span>' + esc(p.deviceInfo || "Unknown") + '</div>' +
            '<div class="approval-meta-item"><span>Location &amp; Time</span>' + esc(p.location || "—") + ' · ' + esc(fmtTime(p.createdAt)) + '</div>' +
          '</div>' +
          '<div class="approval-actions">' +
            '<button type="button" class="btn btn-primary" data-decision-id="' + esc(p.id) + '" data-decision="approve">' + esc(meta.approveText) + '</button>' +
            '<button type="button" class="btn btn-danger-outline" data-decision-id="' + esc(p.id) + '" data-decision="reject">' + esc(meta.rejectText) + '</button>' +
          '</div>' +
        '</article>'
      );
    }).join("");
  }

  function renderRecentActivity() {
    const resolved = STATE.purchases.filter((p) => p.status !== "pending").slice(0, 6);
    const body = $("recentActivityBody");
    if (resolved.length === 0) {
      body.innerHTML = '<tr><td colspan="6" style="text-align:center; color:var(--text-dim);">No resolved activity yet.</td></tr>';
      return;
    }
    body.innerHTML = resolved.map((p) => {
      const meta = EVENT_META[p.event] || EVENT_META.purchase_pending;
      return (
        '<tr>' +
          '<td><span class="badge ' + meta.badge + '">' + esc(meta.label) + '</span></td>' +
          '<td><strong>' + esc(p.merchant) + '</strong><div style="font-size:11.5px; color:var(--text-dim);">' + esc(p.description) + '</div></td>' +
          '<td class="tabular"><strong>' + (p.amount > 0 ? esc(fmtMoney(p.amount, p.currency)) : '—') + '</strong></td>' +
          '<td>' + statusBadge(p.status) + '</td>' +
          '<td><code class="mono" style="font-size:11.5px; color:var(--text-muted);">' + esc(p.callbackStatus || "—") + '</code></td>' +
          '<td style="color:var(--text-muted); font-size:12px;">' + esc(fmtTime(p.updatedAt)) + '</td>' +
        '</tr>'
      );
    }).join("");
  }

  function statusBadge(status) {
    if (status === "approved") return '<span class="badge badge-success">Approved</span>';
    if (status === "rejected") return '<span class="badge badge-danger">Rejected</span>';
    return '<span class="badge badge-warning">Pending</span>';
  }

  function renderHistoryTable() {
    const q = ($("historySearch").value || "").trim().toLowerCase();
    const st = $("historyStatusFilter").value;
    const ev = $("historyEventFilter").value;

    const filtered = STATE.purchases.filter((p) => {
      if (st !== "all" && p.status !== st) return false;
      if (ev !== "all" && p.event !== ev) return false;
      if (q) {
        const hay = (p.merchant + " " + p.id + " " + p.description + " " + p.event).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const body = $("historyTableBody");
    if (filtered.length === 0) {
      body.innerHTML = '<tr><td colspan="8" style="text-align:center; color:var(--text-dim); padding:28px;">No matching transactions found.</td></tr>';
      return;
    }

    body.innerHTML = filtered.map((p) => {
      const meta = EVENT_META[p.event] || EVENT_META.purchase_pending;
      const riskCls = p.riskLevel === "high" ? "badge-danger" : p.riskLevel === "medium" ? "badge-warning" : "badge-neutral";
      return (
        '<tr>' +
          '<td><code class="mono" style="font-size:12px;">' + esc(p.id) + '</code><div style="font-size:11px; color:var(--text-dim);">' + esc(fmtTime(p.createdAt)) + '</div></td>' +
          '<td><span class="badge ' + meta.badge + '">' + esc(meta.label) + '</span></td>' +
          '<td><strong>' + esc(p.merchant) + '</strong><div style="font-size:11.5px; color:var(--text-muted);">' + esc(p.description) + '</div></td>' +
          '<td class="tabular"><strong>' + (p.amount > 0 ? esc(fmtMoney(p.amount, p.currency)) : '—') + '</strong></td>' +
          '<td><span class="badge ' + riskCls + '">' + esc(p.riskLevel) + '</span></td>' +
          '<td>' + statusBadge(p.status) + '</td>' +
          '<td><code class="mono" style="font-size:11.5px;">' + esc(p.callbackStatus || "—") + '</code></td>' +
          '<td><button type="button" class="btn btn-ghost btn-sm" data-inspect-id="' + esc(p.id) + '">Inspect</button></td>' +
        '</tr>'
      );
    }).join("");
  }

  function renderSites() {
    const firstSite = STATE.sites[0];
    const sampleApiKey = firstSite ? firstSite.ApiKey : "gp_live_your_api_key";
    const sampleUid = STATE.user ? STATE.user.id : "12345";
    $("siteCallback").placeholder = window.location.origin + "/api/merchant-sim/callback";

    $("webhookCurlExample").textContent =
      'curl -X POST ' + STATE.webhookEndpoint + ' \\\n' +
      '  -H "Content-Type: application/json" \\\n' +
      '  -H "X-API-Key: ' + sampleApiKey + '" \\\n' +
      '  -d \'{\n' +
      '    "event": "purchase_pending",\n' +
      '    "userId": "' + sampleUid + '",\n' +
      '    "amount": 99.99,\n' +
      '    "merchant": "Amazon"\n' +
      '  }\'';

    const wrap = $("sitesList");
    if (STATE.sites.length === 0) {
      wrap.innerHTML = '<div class="empty-state"><h4>No connected websites yet</h4><p>Add your first website on the left to generate webhook credentials.</p></div>';
      return;
    }

    wrap.innerHTML = STATE.sites.map((s) =>
      '<div class="site-card">' +
        '<div class="site-card-header">' +
          '<div>' +
            '<strong>' + esc(s.SiteName) + '</strong> ' +
            '<span class="badge badge-success">Connected</span>' +
            '<div style="font-size:12px; color:var(--text-muted);">' + esc(s.Domain) + ' · Connected ' + esc(fmtTime(s.ConnectedAt)) + '</div>' +
          '</div>' +
          '<button type="button" class="btn btn-danger-outline btn-sm" data-delete-site="' + esc(s.Id) + '">Disconnect</button>' +
        '</div>' +
        '<div class="secret-row"><span>API Key</span><code>' + esc(s.ApiKey) + '</code><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(s.ApiKey) + '">Copy</button></div>' +
        '<div class="secret-row"><span>Webhook Secret</span><code>' + esc(s.WebhookSecret) + '</code><button type="button" class="btn btn-ghost btn-sm" data-copy="' + esc(s.WebhookSecret) + '">Copy</button></div>' +
        '<div class="secret-row"><span>Callback URL</span><code>' + esc(s.CallbackUrl) + '</code></div>' +
      '</div>'
    ).join("");
  }

  function renderCards() {
    const grid = $("cardsGrid");
    if (STATE.cards.length === 0) {
      grid.innerHTML = '<div class="empty-state"><h4>No cards detected</h4></div>';
      return;
    }

    grid.innerHTML = STATE.cards.map((c) => {
      const frozen = c.Status === "frozen";
      const statusPill = frozen
        ? '<span class="badge badge-danger">Frozen</span>'
        : c.Status === "pending_review"
          ? '<span class="badge badge-warning">Pending Review</span>'
          : '<span class="badge badge-success">Active</span>';
      return (
        '<div class="payment-card' + (frozen ? ' frozen' : '') + '">' +
          '<div style="display:flex; justify-content:space-between; align-items:center;">' +
            '<strong>' + esc(c.Brand) + '</strong>' +
            statusPill +
          '</div>' +
          '<div class="payment-card-digits">•••• •••• •••• ' + esc(c.Last4) + '</div>' +
          '<div style="display:flex; justify-content:space-between; align-items:flex-end; gap:10px;">' +
            '<div style="font-size:12px; color:var(--text-muted);">' +
              '<div>' + esc(c.Nickname || "Payment Card") + '</div>' +
              '<div>Added via ' + esc(c.AddedVia || "Website") + ' · Exp ' + esc(String(c.ExpMonth).padStart(2, "0") + "/" + c.ExpYear) + '</div>' +
            '</div>' +
            '<button type="button" class="btn btn-sm ' + (frozen ? 'btn-primary' : 'btn-danger-outline') + '" data-toggle-card="' + esc(c.Id) + '">' +
              (frozen ? 'Unfreeze' : 'Freeze Card') +
            '</button>' +
          '</div>' +
        '</div>'
      );
    }).join("");
  }

  function renderSecurityView() {
    if (!STATE.user) return;
    $("largeTxThreshold").value = STATE.user.largeTxThreshold || 250;
    $("biometricToggle").checked = Boolean(STATE.user.biometricEnabled);

    const enabled = Boolean(STATE.user.totpEnabled);
    $("twoFaBadge").textContent = enabled ? "Enabled (RFC 6238)" : "Disabled";
    $("twoFaBadge").className = "badge " + (enabled ? "badge-success" : "badge-neutral");
    $("twoFaSetupArea").classList.toggle("hidden", enabled);
    $("disable2faBtn").classList.toggle("hidden", !enabled);
    if (enabled) {
      $("twoFaActivePanel").classList.remove("hidden");
      $("twoFaVerifyFormWrap").classList.add("hidden");
      startLiveTotpPolling();
    }

    const integrity = (STATE.stats && STATE.stats.auditIntegrity) || { valid: true, checkedCount: STATE.auditLogs.length };
    $("chainIntegrityBadge").textContent = integrity.valid
      ? "Chain Verified (" + integrity.checkedCount + " entries)"
      : "Tamper Detected!";
    $("chainIntegrityBadge").className = "badge " + (integrity.valid ? "badge-success" : "badge-danger");

    const body = $("auditLogsBody");
    if (STATE.auditLogs.length === 0) {
      body.innerHTML = '<tr><td colspan="6" style="text-align:center; color:var(--text-dim);">No audit entries yet.</td></tr>';
      return;
    }
    body.innerHTML = STATE.auditLogs.map((l) => {
      const actCls = l.Action === "approve" || l.Action === "card_unfreeze" ? "badge-success" : "badge-danger";
      return (
        '<tr>' +
          '<td style="font-size:12px; color:var(--text-muted);">' + esc(fmtTime(l.ApprovedAt)) + '</td>' +
          '<td><span class="badge ' + actCls + '">' + esc(l.Action) + '</span></td>' +
          '<td><strong>' + esc(l.Merchant) + '</strong>' + (l.Amount > 0 ? ' <span class="tabular" style="color:var(--text-muted);">(' + esc(fmtMoney(l.Amount, "USD")) + ')</span>' : '') + '</td>' +
          '<td><span class="badge badge-info">' + esc(l.VerificationMethod) + '</span></td>' +
          '<td><code class="mono" style="font-size:11.5px;" title="' + esc(l.Signature) + '">' + esc(shortHash(l.Signature)) + '</code></td>' +
          '<td><code class="mono" style="font-size:11.5px; color:var(--primary);" title="' + esc(l.EntryHash) + '">' + esc(shortHash(l.EntryHash)) + '</code></td>' +
        '</tr>'
      );
    }).join("");
  }

  function renderMerchantOrders() {
    const wrap = $("merchantOrdersList");
    if (!wrap) return;
    if (STATE.merchantOrders.length === 0) {
      wrap.innerHTML = '<div class="empty-state"><h4>No merchant orders sent yet</h4><p>Dispatch a webhook on the left to watch live callback status updates.</p></div>';
      return;
    }

    wrap.innerHTML = STATE.merchantOrders.slice(0, 10).map((o) => {
      const st = o.WebsiteStatus || "awaiting_approval";
      const cls = st === "awaiting_approval" ? "badge-warning"
        : (st === "completed" || st === "card_verified" || st === "subscription_active" || st === "session_trusted" || st === "change_applied")
          ? "badge-success" : "badge-danger";
      return (
        '<div class="site-card">' +
          '<div class="site-card-header" style="margin-bottom:6px;">' +
            '<div><strong>' + esc(o.Merchant) + '</strong> · <code class="mono" style="font-size:11.5px;">' + esc(o.OrderId) + '</code></div>' +
            '<span class="badge ' + cls + '">' + esc(st.replace(/_/g, " ")) + '</span>' +
          '</div>' +
          '<div style="font-size:12.5px; color:var(--text-muted); margin-bottom:6px;">' +
            esc(o.Description || "") + (o.Amount > 0 ? " — <strong>" + esc(fmtMoney(o.Amount, o.Currency)) + "</strong>" : "") +
          '</div>' +
          '<div style="font-size:11.5px; color:var(--text-dim);">' +
            'Purchase ID: <code class="mono">' + esc(o.PurchaseId) + '</code> · ' +
            (o.CallbackPayloadJson
              ? 'Callback Verified: <strong style="color:' + (o.SignatureValid ? 'var(--primary)' : 'var(--warning)') + ';">' + (o.SignatureValid ? 'HMAC Valid ✓' : 'Received') + '</strong>'
              : 'Waiting for user decision in GuardPay…') +
          '</div>' +
        '</div>'
      );
    }).join("");
  }

  function openReceiptModal(purchaseId) {
    const p = STATE.purchases.find((x) => x.id === purchaseId);
    if (!p) return;
    $("receiptBody").innerHTML =
      '<div class="approval-meta" style="margin-bottom:14px;">' +
        '<div class="approval-meta-item"><span>Purchase ID</span><code class="mono">' + esc(p.id) + '</code></div>' +
        '<div class="approval-meta-item"><span>Order ID</span><code class="mono">' + esc(p.orderId) + '</code></div>' +
        '<div class="approval-meta-item"><span>Merchant</span><strong>' + esc(p.merchant) + '</strong></div>' +
        '<div class="approval-meta-item"><span>Amount</span><strong class="tabular">' + esc(fmtMoney(p.amount, p.currency)) + '</strong></div>' +
        '<div class="approval-meta-item"><span>Status</span>' + statusBadge(p.status) + '</div>' +
        '<div class="approval-meta-item"><span>Verification</span><code class="mono">' + esc(p.verificationMethod || "pending") + '</code></div>' +
        '<div class="approval-meta-item"><span>Callback Status</span><code class="mono">' + esc(p.callbackStatus || "—") + '</code></div>' +
        '<div class="approval-meta-item"><span>Updated At</span>' + esc(fmtTime(p.updatedAt)) + '</div>' +
      '</div>' +
      '<div class="form-group"><label>Transaction Signature (HMAC-SHA256)</label>' +
      '<div class="code-block">' + esc(p.approvalSignature || "Not yet signed (awaiting user decision)") + '</div></div>' +
      '<div class="form-group"><label>Callback Destination</label>' +
      '<div class="code-block">' + esc(p.callbackUrl || "None") + '</div></div>';
    $("receiptModal").classList.remove("hidden");
  }

  // ==================== 2FA LIVE POLLING ====================

  async function refreshTotpHelper() {
    if (!STATE.token) return;
    try {
      const res = await api("/api/security/2fa/current-code");
      $("liveTotpCode").textContent = res.code;
      $("liveTotpTimer").textContent = res.secondsRemaining + "s";
      if (!$("stepUpModal").classList.contains("hidden")) {
        $("modalTotpHelper").textContent = res.code;
      }
    } catch (_) {}
  }

  function startLiveTotpPolling() {
    if (STATE.totpTimer) return;
    refreshTotpHelper();
    STATE.totpTimer = setInterval(refreshTotpHelper, 2000);
  }

  // ==================== QUICK WEBHOOK TRIGGERS ====================

  async function triggerQuickEvent(preset) {
    if (!STATE.user) return;
    const base = { userId: STATE.user.id };
    let payload;
    switch (preset) {
      case "amazon_99":
        payload = Object.assign(base, {
          event: "purchase_pending",
          merchant: "Amazon",
          amount: 99.99,
          cardLast4: "4242",
          cardBrand: "Visa",
          description: "Amazon purchase: $99.99 — Approve this transaction?"
        });
        break;
      case "large_tx":
        payload = Object.assign(base, {
          event: "large_transaction",
          merchant: "Apple Online Store",
          amount: 1250.00,
          cardLast4: "9104",
          cardBrand: "Mastercard",
          device: "Safari on iPadOS 18",
          location: "Miami, US",
          description: "High-value checkout: iPad Pro 13-inch ($1,250.00)"
        });
        break;
      case "card_added":
        payload = Object.assign(base, {
          event: "card_added",
          merchant: "Stripe Billing Portal",
          amount: 0,
          cardLast4: String(Math.floor(1000 + Math.random() * 9000)),
          cardBrand: "Amex",
          description: "New Amex payment card added to your website account"
        });
        break;
      case "subscription":
        payload = Object.assign(base, {
          event: "subscription_started",
          merchant: "CloudSuite Pro",
          amount: 29.99,
          cardLast4: "4242",
          cardBrand: "Visa",
          description: "New recurring monthly subscription ($29.99/mo)"
        });
        break;
      case "new_device":
        payload = Object.assign(base, {
          event: "new_device_login",
          merchant: "Amazon Marketplace",
          amount: 0,
          device: "Firefox 132 on Linux",
          location: "Frankfurt, DE",
          description: "Sign-in attempt from unrecognized Linux device in Frankfurt"
        });
        break;
      default:
        return;
    }

    try {
      await api("/api/merchant-sim/trigger", { method: "POST", body: payload });
      toast("Signed webhook dispatched to GuardPay API!", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  // ==================== CSV EXPORT ====================

  function exportHistoryCsv() {
    const headers = ["id", "createdAt", "event", "merchant", "amount", "currency", "riskLevel", "status", "callbackStatus", "approvalSignature"];
    const rows = [headers.join(",")];
    STATE.purchases.forEach((p) => {
      rows.push(headers.map((h) => '"' + String(p[h] == null ? "" : p[h]).replace(/"/g, '""') + '"').join(","));
    });
    const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "guardpay-transactions.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  // ==================== NAVIGATION ====================

  function switchView(view) {
    STATE.activeView = view;
    $("pageTitle").textContent = VIEW_TITLES[view] || "GuardPay";
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-view") === view);
    });
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("hidden", sec.id !== "view-" + view);
    });
  }

  // ==================== EVENT BINDINGS ====================

  function bindEvents() {
    $("tabLoginBtn").addEventListener("click", () => setAuthMode("login"));
    $("tabRegisterBtn").addEventListener("click", () => setAuthMode("register"));

    $("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      clearAuthAlert();
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: {
            email: $("loginEmail").value.trim(),
            password: $("loginPassword").value,
            totpCode: $("loginTotp").value.trim()
          }
        });
        if (res.requires2FA) {
          $("login2faGroup").classList.remove("hidden");
          showAuthAlert("2FA is enabled on this account. Enter your 6-digit authenticator code.", "info");
          $("loginTotp").focus();
          return;
        }
        await onLoginSuccess(res.token, res.user);
      } catch (err) {
        showAuthAlert(err.message, "error");
      }
    });

    $("registerForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      clearAuthAlert();
      try {
        const res = await api("/api/auth/register", {
          method: "POST",
          body: {
            name: $("regName").value.trim(),
            email: $("regEmail").value.trim(),
            password: $("regPassword").value
          }
        });
        await onLoginSuccess(res.token, res.user);
        toast("Protected GuardPay account created!", "success");
      } catch (err) {
        showAuthAlert(err.message, "error");
      }
    });

    $("demoLoginBtn").addEventListener("click", async () => {
      clearAuthAlert();
      try {
        const res = await api("/api/auth/demo", { method: "POST" });
        await onLoginSuccess(res.token, res.user);
        toast("Signed into Demo Account (Alex Rivera · ID 12345)", "success");
      } catch (err) {
        showAuthAlert(err.message, "error");
      }
    });

    $("logoutBtn").addEventListener("click", logout);
    $("refreshBtn").addEventListener("click", () => { loadDashboard(); toast("Dashboard refreshed", "success"); });
    $("pushPermBtn").addEventListener("click", requestBrowserPush);
    $("goHistoryBtn").addEventListener("click", () => switchView("history"));
    $("exportCsvBtn").addEventListener("click", exportHistoryCsv);

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    });

    // Global delegated clicks for dynamic elements
    document.body.addEventListener("click", async (e) => {
      const quickBtn = e.target.closest("[data-quick-event]");
      if (quickBtn) {
        await triggerQuickEvent(quickBtn.getAttribute("data-quick-event"));
        return;
      }

      const decBtn = e.target.closest("[data-decision-id]");
      if (decBtn) {
        const id = decBtn.getAttribute("data-decision-id");
        const action = decBtn.getAttribute("data-decision");
        await submitDecision(id, action);
        return;
      }

      const dismissBtn = e.target.closest("[data-dismiss-push]");
      if (dismissBtn) {
        removePushPopup(dismissBtn.getAttribute("data-dismiss-push"));
        return;
      }

      const inspectBtn = e.target.closest("[data-inspect-id]");
      if (inspectBtn) {
        openReceiptModal(inspectBtn.getAttribute("data-inspect-id"));
        return;
      }

      const copyBtn = e.target.closest("[data-copy]");
      if (copyBtn) {
        const val = copyBtn.getAttribute("data-copy");
        navigator.clipboard.writeText(val).then(() => toast("Copied to clipboard", "success")).catch(() => {});
        return;
      }

      const delSite = e.target.closest("[data-delete-site]");
      if (delSite) {
        const id = delSite.getAttribute("data-delete-site");
        try {
          await api("/api/sites/" + encodeURIComponent(id), { method: "DELETE" });
          toast("Website disconnected", "success");
          await loadDashboard();
        } catch (err) { toast(err.message, "error"); }
        return;
      }

      const cardBtn = e.target.closest("[data-toggle-card]");
      if (cardBtn) {
        const id = cardBtn.getAttribute("data-toggle-card");
        try {
          const res = await api("/api/cards/" + encodeURIComponent(id) + "/toggle-freeze", { method: "POST" });
          toast("Card status updated to " + res.card.Status, "success");
          await loadDashboard();
        } catch (err) { toast(err.message, "error"); }
      }
    });

    // History filters
    $("historySearch").addEventListener("input", renderHistoryTable);
    $("historyStatusFilter").addEventListener("change", renderHistoryTable);
    $("historyEventFilter").addEventListener("change", renderHistoryTable);

    // Connect site form
    $("connectSiteForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/sites", {
          method: "POST",
          body: {
            siteName: $("siteName").value.trim(),
            domain: $("siteDomain").value.trim(),
            callbackUrl: $("siteCallback").value.trim()
          }
        });
        $("siteName").value = "";
        $("siteDomain").value = "";
        $("siteCallback").value = "";
        toast("Website connected! Webhook keys generated.", "success");
        await loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    // 2FA setup & verify
    $("setup2faBtn").addEventListener("click", async () => {
      try {
        const res = await api("/api/security/2fa/setup", { method: "POST" });
        $("totpSecretDisplay").textContent = res.secret;
        $("liveTotpCode").textContent = res.currentTestCode;
        $("liveTotpTimer").textContent = res.secondsRemaining + "s";
        $("twoFaSetupArea").classList.add("hidden");
        $("twoFaActivePanel").classList.remove("hidden");
        $("twoFaVerifyFormWrap").classList.remove("hidden");
        startLiveTotpPolling();
      } catch (err) { toast(err.message, "error"); }
    });

    $("verify2faBtn").addEventListener("click", async () => {
      try {
        await api("/api/security/2fa/verify", {
          method: "POST",
          body: { code: $("verify2faInput").value.trim() }
        });
        $("verify2faInput").value = "";
        toast("Two-Factor Authentication (2FA) enabled!", "success");
        await loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    $("disable2faBtn").addEventListener("click", async () => {
      try {
        await api("/api/security/2fa/disable", { method: "POST" });
        $("twoFaActivePanel").classList.add("hidden");
        toast("2FA disabled", "success");
        await loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    // Security settings
    $("securitySettingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/security/settings", {
          method: "PUT",
          body: {
            largeTxThreshold: Number($("largeTxThreshold").value),
            biometricEnabled: $("biometricToggle").checked
          }
        });
        toast("Security policy updated!", "success");
        await loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    // Verify audit chain
    $("verifyChainBtn").addEventListener("click", async () => {
      try {
        const res = await api("/api/audit-logs/verify", { method: "POST" });
        if (res.valid) {
          toast("Audit chain cryptographically verified (" + res.checkedCount + " entries intact)!", "success");
        } else {
          toast("Chain integrity check failed at " + res.brokenLogId, "error");
        }
        await loadDashboard();
      } catch (err) { toast(err.message, "error"); }
    });

    // Built-in Merchant Simulator form
    $("simWebhookForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!STATE.user) return;
      try {
        await api("/api/merchant-sim/trigger", {
          method: "POST",
          body: {
            event: $("simEventType").value,
            userId: STATE.user.id,
            merchant: $("simMerchant").value.trim(),
            amount: Number($("simAmount").value || 0),
            cardLast4: $("simCardLast4").value.trim() || "4242",
            description: $("simDescription").value.trim()
          }
        });
        toast("Merchant webhook dispatched! Check live notification.", "success");
      } catch (err) { toast(err.message, "error"); }
    });

    // Modals
    $("closeStepUpBtn").addEventListener("click", closeStepUpModal);
    $("cancelStepUpBtn").addEventListener("click", closeStepUpModal);
    $("confirmStepUpBtn").addEventListener("click", handleConfirmStepUp);
    $("closeReceiptBtn").addEventListener("click", () => $("receiptModal").classList.add("hidden"));
    $("receiptModal").addEventListener("click", (e) => {
      if (e.target === $("receiptModal")) $("receiptModal").classList.add("hidden");
    });
  }

  // ==================== BOOTSTRAP ====================

  async function init() {
    bindEvents();
    if (STATE.token) {
      try {
        const me = await api("/api/auth/me");
        await onLoginSuccess(STATE.token, me.user);
        return;
      } catch (_) {
        STATE.token = "";
        localStorage.removeItem("guardpay_token");
      }
    }
    $("authScreen").classList.remove("hidden");
    $("appShell").classList.add("hidden");
  }

  init();
})();
