const state = {
  token: localStorage.getItem("aw_token") || "",
  user: JSON.parse(localStorage.getItem("aw_user") || "null"),
  vaultPin: localStorage.getItem("aw_vault_pin") || "1234",
  vaultUnlocked: false,
  folder: "all",
  chats: [],
  activeChatId: null,
  messages: [],
  replyTo: null,
  viewOnce: false,
  ws: null,
  pairPoll: null,
  mediaRecorder: null,
  audioChunks: [],
  pc: null,
  localStream: null,
  activeCall: null
};

const $ = id => document.getElementById(id);

async function api(method, url, body) {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(url, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "خطأ في الطلب");
  return data;
}

function fmtTime(ts) {
  if (!ts) return "";
  return new Date(ts).toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" });
}

function openModal(title, html) {
  $("modal-title").textContent = title;
  $("modal-body").innerHTML = html;
  $("modal-backdrop").classList.remove("hidden");
}
function closeModal() { $("modal-backdrop").classList.add("hidden"); }
$("modal-close").onclick = closeModal;

// --- Auth Tabs ---
document.querySelectorAll("[data-auth-tab]").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll("[data-auth-tab]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.authTab;
    $("login-form").classList.toggle("hidden", tab !== "login");
    $("register-form").classList.toggle("hidden", tab !== "register");
    $("pair-panel").classList.toggle("hidden", tab !== "pair");
    $("auth-error").textContent = "";
    if (tab === "pair") requestPairCode();
  };
});

$("login-form").onsubmit = async e => {
  e.preventDefault();
  try {
    const res = await api("POST", "/api/auth/login", {
      identifier: $("login-id").value,
      password: $("login-pass").value,
      deviceName: "Web Browser",
      deviceType: "web"
    });
    enterApp(res.token, res.user);
  } catch (err) { $("auth-error").textContent = err.message; }
};

$("register-form").onsubmit = async e => {
  e.preventDefault();
  try {
    const res = await api("POST", "/api/auth/register", {
      displayName: $("reg-name").value,
      phone: $("reg-phone").value,
      username: $("reg-user").value,
      password: $("reg-pass").value,
      deviceName: "Web Browser",
      deviceType: "web"
    });
    enterApp(res.token, res.user);
  } catch (err) { $("auth-error").textContent = err.message; }
};

async function requestPairCode() {
  if (state.pairPoll) clearInterval(state.pairPoll);
  const res = await api("POST", "/api/pairing/request", { deviceName: "Web Companion (" + navigator.platform + ")" });
  $("pair-code-box").textContent = res.code;
  $("pair-status").textContent = "بانتظار الموافقة من تطبيق الأندرويد...";
  state.pairPoll = setInterval(async () => {
    try {
      const st = await api("GET", `/api/pairing/status/${res.code}`);
      if (st.status === "approved") {
        clearInterval(state.pairPoll);
        enterApp(st.token, st.user);
      } else if (st.status === "expired") {
        clearInterval(state.pairPoll);
        $("pair-status").textContent = "انتهت صلاحية الرمز — اضغط لتوليد رمز جديد.";
      }
    } catch { }
  }, 2000);
}
$("btn-gen-pair").onclick = requestPairCode;

function enterApp(token, user) {
  state.token = token;
  state.user = user;
  localStorage.setItem("aw_token", token);
  localStorage.setItem("aw_user", JSON.stringify(user));
  $("auth-screen").classList.add("hidden");
  $("main-app").classList.remove("hidden");
  $("me-name").textContent = user.display_name;
  $("me-avatar").textContent = (user.display_name || "A").charAt(0);
  $("me-avatar").style.background = user.avatar_color || "#128C7E";
  const savedTheme = localStorage.getItem("aw_theme") || "ocean";
  document.body.setAttribute("data-theme", savedTheme);
  connectWS();
  loadChats();
}

function connectWS() {
  if (state.ws) state.ws.close();
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws?token=${encodeURIComponent(state.token)}`);
  state.ws = ws;
  ws.onmessage = ev => {
    const data = JSON.parse(ev.data);
    if (data.event === "message:new") {
      // Send explicit recipient delivery ACK to server -> triggers DELIVERED (✓✓) on sender
      if (data.message.sender_id !== state.user.id && ws.readyState === 1) {
        ws.send(JSON.stringify({ type: "message:ack", messageIds: [data.message.id] }));
      }
      if (data.message.chat_id === state.activeChatId) {
        if (!state.messages.some(m => m.id === data.message.id)) {
          state.messages.push(data.message);
          renderMessages();
          api("POST", `/api/chats/${state.activeChatId}/read`, {}).catch(() => { });
        }
      }
      loadChats();
    } else if (data.event === "message:updated") {
      const idx = state.messages.findIndex(m => m.id === data.message.id);
      if (idx >= 0) { state.messages[idx] = data.message; renderMessages(); }
      loadChats();
    } else if (data.event === "message:status") {
      const stLower = String(data.status || "delivered").toLowerCase();
      state.messages.forEach(m => { if (data.messageIds.includes(m.id)) m.status = stLower; });
      renderMessages();
    } else if (data.event === "typing" && data.chatId === state.activeChatId) {
      $("chat-sub").textContent = data.isTyping ? `${data.userName} يكتب الآن...` : "متصل";
    } else if (data.event === "chat:updated" || data.event === "presence") {
      loadChats();
    } else if (data.event === "call:signal") {
      handleCallSignal(data);
    }
  };
  ws.onclose = () => { if (state.token) setTimeout(connectWS, 3000); };
}

async function loadChats() {
  try {
    const res = await api("GET", "/api/chats");
    state.chats = res.chats;
    renderChatList();
  } catch (e) {
    if (e.message.includes("غير مصرّح")) logout();
  }
}

function renderChatList() {
  const q = $("search-input").value.trim().toLowerCase();
  const list = state.chats.filter(c => {
    if (state.folder === "locked") return !!c.locked;
    if (c.locked) return false;
    if (state.folder === "unread" && !c.unread_count) return false;
    if (state.folder === "groups" && c.type !== "group") return false;
    if (["favorites", "work", "family"].includes(state.folder) && c.folder !== state.folder) return false;
    if (q && !(c.display_title || "").toLowerCase().includes(q)) return false;
    return true;
  });

  $("chat-list").innerHTML = list.map(c => {
    const lastText = c.last_message ? (c.last_message.deleted_for_all ? "🚫 رسالة محذوفة" : (c.last_message.type === "audio" ? "🎙️ رسالة صوتية" : c.last_message.type === "image" ? "📷 صورة" : c.last_message.body)) : "ابدأ المحادثة...";
    return `
      <div class="chat-item ${c.id === state.activeChatId ? "selected" : ""}" data-chat-id="${c.id}">
        <div class="avatar" style="background:${c.avatar_color || "#128C7E"}">${(c.display_title || "م").charAt(0)}</div>
        <div class="chat-item-body">
          <div class="chat-item-top">
            <span class="chat-item-name">${c.type === "saved" ? "🔖 " : ""}${escapeHtml(c.display_title || "محادثة")}</span>
            <span class="chat-item-time">${fmtTime(c.last_message?.created_at || c.updated_at)}</span>
          </div>
          <div class="chat-item-preview">
            <span>${escapeHtml(lastText)}</span>
            ${c.unread_count > 0 ? `<span class="unread-badge">${c.unread_count}</span>` : ""}
          </div>
        </div>
      </div>`;
  }).join("") || `<p class="hint" style="padding:20px">لا توجد محادثات في هذا المجلد.</p>`;

  document.querySelectorAll(".chat-item").forEach(el => {
    el.onclick = () => openChat(el.dataset.chatId);
  });
}

document.querySelectorAll(".chip").forEach(ch => {
  ch.onclick = () => {
    const f = ch.dataset.folder;
    if (f === "locked" && !state.vaultUnlocked) {
      const pin = prompt("أدخل رمز PIN لخزنة المحادثات المقفلة (الافتراضي 1234):");
      if (pin !== state.vaultPin) { alert("رمز PIN غير صحيح"); return; }
      state.vaultUnlocked = true;
    }
    state.folder = f;
    document.querySelectorAll(".chip").forEach(b => b.classList.remove("active"));
    ch.classList.add("active");
    renderChatList();
  };
});
$("search-input").oninput = renderChatList;

async function openChat(chatId) {
  state.activeChatId = chatId;
  state.replyTo = null;
  $("reply-preview").classList.add("hidden");
  $("empty-state").classList.add("hidden");
  $("active-chat").classList.remove("hidden");
  const chat = state.chats.find(c => c.id === chatId);
  if (chat) {
    $("chat-title").textContent = chat.display_title;
    $("chat-avatar").textContent = (chat.display_title || "م").charAt(0);
    $("chat-avatar").style.background = chat.avatar_color || "#128C7E";
    $("chat-sub").textContent = chat.type === "group" ? `${chat.members.length} أعضاء` : (chat.peer_online ? "متصل الآن" : (chat.type === "saved" ? "ملاحظاتك الخاصة" : "غير متصل"));
  }
  const res = await api("GET", `/api/chats/${chatId}/messages`);
  state.messages = res.messages;
  renderMessages();
  renderChatList();
  api("POST", `/api/chats/${chatId}/read`, {}).catch(() => { });
}

function escapeHtml(s) {
  return String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function renderMessages() {
  const chat = state.chats.find(c => c.id === state.activeChatId);
  if (chat && chat.pinned_message_id) {
    const pm = state.messages.find(m => m.id === chat.pinned_message_id);
    if (pm) { $("pinned-banner").textContent = `📌 رسالة مثبّتة: ${pm.body}`; $("pinned-banner").classList.remove("hidden"); }
    else $("pinned-banner").classList.add("hidden");
  } else $("pinned-banner").classList.add("hidden");

  $("messages-area").innerHTML = state.messages.map(m => {
    const isMe = m.sender_id === state.user.id;
    const cls = m.type === "system" ? "system" : (isMe ? "me" : "peer");
    const tick = isMe ? (m.status === "read" ? '<span class="tick-read">✓✓</span>' : m.status === "delivered" ? "✓✓" : "✓") : "";

    let content = "";
    if (m.deleted_for_all) {
      content = `<em>🚫 تم حذف هذه الرسالة</em>`;
    } else if (m.view_once && !isMe && (m.viewed_by || []).includes(state.user.id)) {
      content = `<em>1️⃣ تم فتح رسالة العرض لمرة واحدة</em>`;
    } else if (m.view_once && !isMe) {
      content = `<button class="btn-secondary" onclick="openViewOnce('${m.id}')">1️⃣ اضغط للعرض لمرة واحدة</button>`;
    } else if (m.type === "poll" && m.poll) {
      content = `<strong>📊 ${escapeHtml(m.poll.question)}</strong>` + m.poll.options.map(o =>
        `<div class="poll-opt" onclick="votePoll('${m.id}', ${o.id})"><span>${escapeHtml(o.text)}</span><span>${o.votes.length} صوت</span></div>`
      ).join("");
    } else if (m.type === "image" && m.media_url) {
      content = `<img class="msg-img" src="${m.media_url}" alt="صورة" /><div>${escapeHtml(m.body)}</div>`;
    } else if (m.type === "audio" && m.media_url) {
      content = `<audio controls src="${m.media_url}"></audio>`;
    } else if (m.type === "file" && m.media_url) {
      content = `<a href="${m.media_url}" download="${escapeHtml(m.media_name)}">📄 ${escapeHtml(m.media_name || "ملف مرفق")}</a>`;
    } else {
      content = `<div>${escapeHtml(m.body)}</div>`;
    }

    const reacts = Object.values(m.reactions || {});
    return `
      <div class="msg-row ${cls}">
        <div class="msg-bubble">
          ${!isMe && m.type !== "system" ? `<div class="msg-sender">${escapeHtml(m.sender_name)}</div>` : ""}
          ${content}
          <div class="msg-meta">
            ${m.edited_at ? "<span>معدّلة</span>" : ""}
            ${(m.starred_by || []).includes(state.user.id) ? "<span>⭐</span>" : ""}
            <span>${fmtTime(m.created_at)}</span>
            ${tick}
          </div>
          ${reacts.length ? `<div class="msg-reactions">${reacts.join(" ")}</div>` : ""}
          ${m.type !== "system" && !m.deleted_for_all ? `
            <div class="msg-actions">
              <button onclick="reactMsg('${m.id}','❤️')">❤️</button>
              <button onclick="reactMsg('${m.id}','👍')">👍</button>
              <button onclick="pinMsg('${m.id}')">📌</button>
              ${isMe ? `<button onclick="deleteMsg('${m.id}')">🗑️</button>` : ""}
            </div>` : ""}
        </div>
      </div>`;
  }).join("");
  $("messages-area").scrollTop = $("messages-area").scrollHeight;
}

window.reactMsg = (id, emoji) => api("POST", `/api/messages/${id}/react`, { emoji });
window.deleteMsg = id => api("DELETE", `/api/messages/${id}`);
window.votePoll = (id, optId) => api("POST", `/api/messages/${id}/vote`, { optionId: optId });
window.pinMsg = id => api("PATCH", `/api/chats/${state.activeChatId}/settings`, { pinnedMessageId: id });
window.openViewOnce = async id => {
  const m = state.messages.find(x => x.id === id);
  if (m) alert(m.body || "محتوى للعرض لمرة واحدة");
  await api("POST", `/api/messages/${id}/view-once`, {});
};

async function sendCurrentMessage() {
  const text = $("msg-input").value.trim();
  if (!text || !state.activeChatId) return;
  $("msg-input").value = "";
  await api("POST", `/api/chats/${state.activeChatId}/messages`, {
    clientId: "w_" + Date.now(),
    type: "text",
    body: text,
    replyToId: state.replyTo?.id || null,
    viewOnce: state.viewOnce
  });
  state.viewOnce = false;
  $("btn-view-once").classList.remove("active");
}
$("btn-send").onclick = sendCurrentMessage;
$("msg-input").onkeydown = e => { if (e.key === "Enter") sendCurrentMessage(); };
$("msg-input").oninput = () => {
  if (state.ws && state.ws.readyState === 1 && state.activeChatId) {
    state.ws.send(JSON.stringify({ type: "typing", chatId: state.activeChatId, isTyping: true }));
  }
};
$("btn-view-once").onclick = () => {
  state.viewOnce = !state.viewOnce;
  $("btn-view-once").classList.toggle("active", state.viewOnce);
};

// File & Audio upload
$("btn-attach").onclick = () => $("file-input").click();
$("file-input").onchange = async () => {
  const f = $("file-input").files[0];
  if (!f || !state.activeChatId) return;
  const up = await fetch("/api/media/upload", {
    method: "POST",
    headers: { Authorization: `Bearer ${state.token}`, "X-File-Name": encodeURIComponent(f.name), "X-File-Mime": f.type || "application/octet-stream" },
    body: f
  }).then(r => r.json());
  const type = (f.type || "").startsWith("image/") ? "image" : (f.type || "").startsWith("audio/") ? "audio" : "file";
  await api("POST", `/api/chats/${state.activeChatId}/messages`, {
    type, body: type === "image" ? "" : f.name,
    mediaUrl: up.mediaUrl, mediaName: up.mediaName, mediaMime: up.mediaMime, mediaSize: up.mediaSize, viewOnce: state.viewOnce
  });
  $("file-input").value = "";
};

$("btn-record").onclick = async () => {
  if (!state.activeChatId) return;
  if (state.mediaRecorder && state.mediaRecorder.state === "recording") {
    state.mediaRecorder.stop();
    $("btn-record").textContent = "🎙️";
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    state.audioChunks = [];
    state.mediaRecorder = new MediaRecorder(stream);
    state.mediaRecorder.ondataavailable = e => state.audioChunks.push(e.data);
    state.mediaRecorder.onstop = async () => {
      stream.getTracks().forEach(t => t.stop());
      const blob = new Blob(state.audioChunks, { type: "audio/webm" });
      const up = await fetch("/api/media/upload", {
        method: "POST",
        headers: { Authorization: `Bearer ${state.token}`, "X-File-Name": "voice.webm", "X-File-Mime": "audio/webm" },
        body: blob
      }).then(r => r.json());
      await api("POST", `/api/chats/${state.activeChatId}/messages`, {
        type: "audio", body: "رسالة صوتية", mediaUrl: up.mediaUrl, mediaName: "voice.webm", mediaMime: "audio/webm", mediaSize: up.mediaSize
      });
    };
    state.mediaRecorder.start();
    $("btn-record").textContent = "⏹️";
  } catch { alert("تعذّر الوصول إلى الميكروفون"); }
};

// Modals: New Chat, Group, Poll, Schedule, Status, Settings
$("btn-new-chat").onclick = async () => {
  const { users } = await api("GET", "/api/users");
  openModal("بدء محادثة جديدة", users.map(u => `
    <div class="list-row">
      <div><strong>${escapeHtml(u.display_name)}</strong><div class="hint">${escapeHtml(u.phone)}</div></div>
      <button class="btn-primary" onclick="startDirect('${u.id}')">محادثة</button>
    </div>`).join("") || "<p class='hint'>لا يوجد مستخدمون آخرون بعد — سجّل حساباً آخر للتجربة.</p>");
};
window.startDirect = async peerId => {
  const { chat } = await api("POST", "/api/chats/direct", { peerId });
  closeModal();
  await loadChats();
  openChat(chat.id);
};

$("btn-new-group").onclick = async () => {
  const { users } = await api("GET", "/api/users");
  openModal("إنشاء مجموعة جديدة", `
    <input id="g-name" placeholder="اسم المجموعة" />
    <input id="g-desc" placeholder="وصف المجموعة" />
    <div>${users.map(u => `<label style="display:block;margin:6px 0"><input type="checkbox" class="g-mem" value="${u.id}" /> ${escapeHtml(u.display_name)}</label>`).join("")}</div>
    <button class="btn-primary" id="btn-create-grp">إنشاء المجموعة</button>
  `);
  $("btn-create-grp").onclick = async () => {
    const memberIds = [...document.querySelectorAll(".g-mem:checked")].map(x => x.value);
    const { chat } = await api("POST", "/api/chats/group", { name: $("g-name").value, description: $("g-desc").value, memberIds });
    closeModal(); await loadChats(); openChat(chat.id);
  };
};

$("btn-poll").onclick = () => {
  openModal("إنشاء استطلاع رأي", `
    <input id="p-q" placeholder="سؤال الاستطلاع" />
    <input id="p-o1" placeholder="الخيار الأول" />
    <input id="p-o2" placeholder="الخيار الثاني" />
    <input id="p-o3" placeholder="الخيار الثالث (اختياري)" />
    <button class="btn-primary" id="btn-send-poll">نشر الاستطلاع</button>
  `);
  $("btn-send-poll").onclick = async () => {
    const options = [$("p-o1").value, $("p-o2").value, $("p-o3").value].map(x => x.trim()).filter(Boolean);
    await api("POST", `/api/chats/${state.activeChatId}/messages`, { type: "poll", body: $("p-q").value, poll: { question: $("p-q").value, options } });
    closeModal();
  };
};

$("btn-schedule").onclick = () => {
  openModal("جدولة رسالة تلقائية", `
    <textarea id="sc-body" rows="3" placeholder="نص الرسالة المجدولة..."></textarea>
    <label>الإرسال بعد (بالثواني أو الدقائق):</label>
    <select id="sc-delay">
      <option value="10">بعد 10 ثوانٍ (للتجربة)</option>
      <option value="60">بعد دقيقة واحدة</option>
      <option value="600">بعد 10 دقائق</option>
      <option value="3600">بعد ساعة</option>
    </select>
    <button class="btn-primary" id="btn-save-sched">جدولة</button>
  `);
  $("btn-save-sched").onclick = async () => {
    const sendAt = Date.now() + Number($("sc-delay").value) * 1000;
    await api("POST", "/api/scheduled", { chatId: state.activeChatId, body: $("sc-body").value, sendAt });
    closeModal(); alert("تمت جدولة الرسالة بنجاح!");
  };
};

$("btn-chat-opts").onclick = () => {
  const chat = state.chats.find(c => c.id === state.activeChatId);
  if (!chat) return;
  openModal("خيارات المحادثة الذكية", `
    <label>تصنيف المجلد:</label>
    <select id="opt-folder">
      <option value="all" ${chat.folder === "all" ? "selected" : ""}>الكل</option>
      <option value="favorites" ${chat.folder === "favorites" ? "selected" : ""}>المفضلة</option>
      <option value="work" ${chat.folder === "work" ? "selected" : ""}>العمل</option>
      <option value="family" ${chat.folder === "family" ? "selected" : ""}>العائلة</option>
    </select>
    <label><input type="checkbox" id="opt-lock" ${chat.locked ? "checked" : ""} /> قفل المحادثة داخل الخزنة 🔒</label>
    <label>الرسائل ذاتية الاختفاء:</label>
    <select id="opt-disappear">
      <option value="0" ${!chat.disappearing_sec ? "selected" : ""}>معطّلة</option>
      <option value="60" ${chat.disappearing_sec === 60 ? "selected" : ""}>بعد دقيقة واحدة</option>
      <option value="86400" ${chat.disappearing_sec === 86400 ? "selected" : ""}>بعد 24 ساعة</option>
    </select>
    <button class="btn-primary" id="btn-save-opts">حفظ</button>
  `);
  $("btn-save-opts").onclick = async () => {
    await api("PATCH", `/api/chats/${chat.id}/prefs`, { folder: $("opt-folder").value, locked: $("opt-lock").checked });
    await api("PATCH", `/api/chats/${chat.id}/settings`, { disappearingSec: Number($("opt-disappear").value) });
    closeModal(); loadChats();
  };
};

$("btn-statuses").onclick = async () => {
  const { statuses } = await api("GET", "/api/statuses");
  openModal("الحالات (24 ساعة)", `
    <input id="st-text" placeholder="اكتب حالتك الجديدة..." />
    <button class="btn-primary" id="btn-post-st">نشر حالة</button>
    <hr/>
    ${statuses.map(s => `<div class="list-row" style="background:${s.bg_color};color:#fff"><div><strong>${escapeHtml(s.user_name)}</strong><div>${escapeHtml(s.text_content)}</div></div><span>👁️ ${s.viewers.length}</span></div>`).join("") || "<p class='hint'>لا توجد حالات حالياً</p>"}
  `);
  $("btn-post-st").onclick = async () => {
    await api("POST", "/api/statuses", { textContent: $("st-text").value, bgColor: "#128C7E" });
    closeModal();
  };
};

$("btn-settings").onclick = async () => {
  const { sessions } = await api("GET", "/api/sessions");
  openModal("الإعدادات والأجهزة المرتبطة", `
    <label>المظهر (Theme):</label>
    <select id="set-theme">
      <option value="emerald">أخضر واتساب الكلاسيكي</option>
      <option value="dark">الوضع الليلي الداكن</option>
      <option value="ocean">أزرق محيطي</option>
      <option value="gold">ذهبي دافئ</option>
    </select>
    <label>ربط جهاز مصاحب جديد (أدخل رمز الـ 6 أرقام):</label>
    <div style="display:flex;gap:8px"><input id="approve-code" placeholder="123456" style="flex:1"/><button class="btn-primary" id="btn-approve">ربط</button></div>
    <div><strong>الأجهزة المتصلة (${sessions.length}):</strong>
      ${sessions.map(s => `<div class="list-row"><span>📱 ${escapeHtml(s.device_name)} (${s.device_type})</span></div>`).join("")}
    </div>
    <button class="btn-secondary" id="btn-backup">تصدير نسخة احتياطية JSON</button>
    <button class="btn-secondary" style="color:#DC2626" id="btn-logout">تسجيل الخروج</button>
  `);
  $("set-theme").value = localStorage.getItem("aw_theme") || "emerald";
  $("set-theme").onchange = () => {
    localStorage.setItem("aw_theme", $("set-theme").value);
    document.body.setAttribute("data-theme", $("set-theme").value);
  };
  $("btn-approve").onclick = async () => {
    try { await api("POST", "/api/pairing/approve", { code: $("approve-code").value }); alert("تم ربط الجهاز المصاحب بنجاح!"); closeModal(); }
    catch (e) { alert(e.message); }
  };
  $("btn-backup").onclick = async () => {
    const { backup } = await api("GET", "/api/backup/export");
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "anees_whatsapp_backup.json"; a.click();
  };
  $("btn-logout").onclick = logout;
};

function logout() {
  localStorage.removeItem("aw_token");
  localStorage.removeItem("aw_user");
  location.reload();
}

// --- WebRTC Audio/Video Calls ---
async function startCall(callType) {
  const chat = state.chats.find(c => c.id === state.activeChatId);
  if (!chat || !chat.peer) return alert("المكالمات متاحة في المحادثات الفردية");
  state.activeCall = { peerId: chat.peer.user_id, callType };
  $("call-peer").textContent = chat.display_title;
  $("call-state").textContent = "جارٍ الاتصال...";
  $("btn-accept-call").classList.add("hidden");
  $("call-overlay").classList.remove("hidden");
  try {
    state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: callType === "video" });
    $("local-video").srcObject = state.localStream;
    state.pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    state.localStream.getTracks().forEach(t => state.pc.addTrack(t, state.localStream));
    state.pc.ontrack = ev => { $("remote-video").srcObject = ev.streams[0]; };
    state.pc.onicecandidate = ev => {
      if (ev.candidate) state.ws.send(JSON.stringify({ type: "call:signal", toUserId: chat.peer.user_id, action: "ice", candidate: ev.candidate }));
    };
    const offer = await state.pc.createOffer();
    await state.pc.setLocalDescription(offer);
    state.ws.send(JSON.stringify({ type: "call:signal", toUserId: chat.peer.user_id, callType, action: "offer", sdp: offer }));
  } catch (e) { endCallUI(); alert("تعذّر بدء المكالمة: " + e.message); }
}

async function handleCallSignal(sig) {
  if (sig.action === "offer") {
    state.activeCall = { peerId: sig.fromUserId, callType: sig.callType, offer: sig.sdp, callId: sig.callId };
    $("call-peer").textContent = sig.fromName;
    $("call-state").textContent = sig.callType === "video" ? "مكالمة فيديو واردة..." : "مكالمة صوتية واردة...";
    $("btn-accept-call").classList.remove("hidden");
    $("call-overlay").classList.remove("hidden");
  } else if (sig.action === "answer" && state.pc) {
    await state.pc.setRemoteDescription(new RTCSessionDescription(sig.sdp));
    $("call-state").textContent = "متصل الآن";
  } else if (sig.action === "ice" && state.pc && sig.candidate) {
    await state.pc.addIceCandidate(new RTCIceCandidate(sig.candidate));
  } else if (sig.action === "end" || sig.action === "reject") {
    endCallUI();
  }
}

$("btn-accept-call").onclick = async () => {
  const c = state.activeCall;
  if (!c) return;
  $("btn-accept-call").classList.add("hidden");
  $("call-state").textContent = "متصل الآن";
  state.localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: c.callType === "video" });
  $("local-video").srcObject = state.localStream;
  state.pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
  state.localStream.getTracks().forEach(t => state.pc.addTrack(t, state.localStream));
  state.pc.ontrack = ev => { $("remote-video").srcObject = ev.streams[0]; };
  state.pc.onicecandidate = ev => {
    if (ev.candidate) state.ws.send(JSON.stringify({ type: "call:signal", toUserId: c.peerId, callId: c.callId, action: "ice", candidate: ev.candidate }));
  };
  await state.pc.setRemoteDescription(new RTCSessionDescription(c.offer));
  const ans = await state.pc.createAnswer();
  await state.pc.setLocalDescription(ans);
  state.ws.send(JSON.stringify({ type: "call:signal", toUserId: c.peerId, callId: c.callId, action: "answer", sdp: ans }));
};

function endCallUI() {
  if (state.pc) { state.pc.close(); state.pc = null; }
  if (state.localStream) { state.localStream.getTracks().forEach(t => t.stop()); state.localStream = null; }
  state.activeCall = null;
  $("call-overlay").classList.add("hidden");
}
$("btn-end-call").onclick = () => {
  if (state.activeCall && state.ws) {
    state.ws.send(JSON.stringify({ type: "call:signal", toUserId: state.activeCall.peerId, callId: state.activeCall.callId, action: "end" }));
  }
  endCallUI();
};
$("btn-call-audio").onclick = () => startCall("audio");
$("btn-call-video").onclick = () => startCall("video");

// Auto-login if saved session exists
if (state.token && state.user) enterApp(state.token, state.user);
