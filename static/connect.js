const csrf = document.querySelector('meta[name=csrf]').content;
const $ = id => document.getElementById(id);
const api = (u, body) => fetch(u, body === undefined ? {} : {method:"POST", headers:{"Content-Type":"application/json","X-CSRF":csrf}, body:JSON.stringify(body)}).then(r => r.json().then(j => ({ok:r.ok, ...j})));
const CFG = {iceServers:[{urls:"stun:stun.l.google.com:19302"}]};
const sleep = ms => new Promise(r => setTimeout(r, ms));
let last = 0;

$("tabHost").onclick = () => { $("host").hidden=false; $("guest").hidden=true; $("tabHost").classList.add("on"); $("tabGuest").classList.remove("on"); };
$("tabGuest").onclick = () => { $("host").hidden=true; $("guest").hidden=false; $("tabGuest").classList.add("on"); $("tabHost").classList.remove("on"); };
if (new URLSearchParams(location.search).get("mode") === "guest") $("tabGuest").onclick();
$("codeIn").addEventListener("input", e => {
  let v = e.target.value.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8);
  e.target.value = v.length > 4 ? v.slice(0,4) + "-" + v.slice(4) : v;
});

function wire(pc, code) {
  pc.onicecandidate = e => e.candidate && api("/api/signal/" + code, {kind:"ice", payload:e.candidate});
}
async function poll(code, handler, stop) {
  while (!stop()) {
    const r = await api("/api/signal/" + code + "?after=" + last);
    for (const m of (r.items || [])) { last = m.id; await handler(m); }
    await sleep(1000);
  }
}

// ---- 호스트(PC) ----
let agent = null;
$("agentBtn").onclick = () => {
  $("agentState").textContent = "연결 시도 중…";
  let opened = false;
  const ws = new WebSocket("ws://127.0.0.1:8765");
  ws.onopen = () => (opened = true, ws.send(JSON.stringify({t:"auth", token:$("tokenIn").value.trim().toUpperCase()})));
  ws.onmessage = e => { if (JSON.parse(e.data).ok) { agent = ws; $("allowCtl").disabled = false; $("agentState").textContent = "에이전트 연결됨. 체크하면 상대가 조작할 수 있습니다."; } };
  ws.onclose = () => { agent = null; $("allowCtl").checked = false; $("allowCtl").disabled = true; $("agentState").textContent = opened ? "토큰이 틀렸거나 에이전트가 연결을 거부했습니다. 에이전트 창의 메시지를 확인하세요." : "에이전트에 닿지 못했습니다. ①agent.py 실행 중인지 ②--site 주소가 지금 주소창과 똑같은지 ③주소창 자물쇠 → 사이트 설정에서 '로컬 네트워크 접근'을 허용으로 바꿨는지 확인하세요."; };
};
$("allowCtl").onchange = e => { if (e.target.checked && !confirm("상대가 이 PC의 마우스/키보드를 조작할 수 있습니다. 허용할까요?")) e.target.checked = false; };
$("startHost").onclick = async () => {
  let stream;
  try { stream = await navigator.mediaDevices.getDisplayMedia({video:true}); }
  catch { alert("이 기기/브라우저에서는 화면 공유를 쓸 수 없습니다. PC 크롬·엣지에서 시도해 주세요."); return; }
  const {code} = await api("/api/code/new", {});
  $("codeBox").hidden = false; $("codeText").textContent = code.slice(0,4) + "-" + code.slice(4);
  $("startHost").hidden = true;
  const pc = new RTCPeerConnection(CFG); wire(pc, code);
  stream.getTracks().forEach(t => pc.addTrack(t, stream));
  const dc = pc.createDataChannel("ctl");
  dc.onmessage = e => {
    if (!$("allowCtl").checked || !agent || agent.readyState !== 1) return;
    try { const m = JSON.parse(e.data); if (typeof m === "object") agent.send(JSON.stringify(m)); } catch {}
  };
  let done = false;
  stream.getVideoTracks()[0].onended = () => { done = true; pc.close(); $("hostState").textContent = "공유 종료됨"; };
  pc.onconnectionstatechange = () => { if (pc.connectionState === "connected") $("hostState").textContent = "연결됨 ✔ (코드는 사용 완료)"; };
  while (!done) {
    const s = await api("/api/pair/" + code + "/status");
    if (s.expired) { $("hostState").textContent = "코드 만료됨. 새로고침 후 다시 시도하세요."; return; }
    if (s.joined) break; await sleep(1000);
  }
  if (done) return;
  $("hostState").textContent = "상대 입력 완료, 연결 중…";
  await pc.setLocalDescription(await pc.createOffer());
  await api("/api/signal/" + code, {kind:"offer", payload:pc.localDescription});
  poll(code, async m => {
    if (m.kind === "answer") await pc.setRemoteDescription(m.payload);
    else if (m.kind === "ice") await pc.addIceCandidate(m.payload).catch(()=>{});
  }, () => done);
};

// ---- 게스트(폰) ----
$("joinBtn").onclick = async () => {
  const r = await api("/api/code/join", {code:$("codeIn").value});
  if (!r.ok) { $("guestState").textContent = r.error || "실패"; return; }
  const code = r.code; $("guestState").textContent = "연결 중…";
  const pc = new RTCPeerConnection(CFG); wire(pc, code);
  pc.ondatachannel = e => { ctl = e.channel; };
  pc.ontrack = e => { const v = $("view"); v.srcObject = e.streams[0]; $("viewWrap").hidden = false; setupControl(v); $("guest").hidden = true; document.querySelector(".tabs").hidden = true; };
  poll(code, async m => {
    if (m.kind === "offer") {
      await pc.setRemoteDescription(m.payload);
      await pc.setLocalDescription(await pc.createAnswer());
      await api("/api/signal/" + code, {kind:"answer", payload:pc.localDescription});
    } else if (m.kind === "ice") await pc.addIceCandidate(m.payload).catch(()=>{});
  }, () => pc.connectionState === "closed");
};

// ---- 조작 입력 (보는 쪽) ----
let ctl = null;
const send = m => ctl && ctl.readyState === "open" && ctl.send(JSON.stringify(m));
function pos(v, cx, cy) {
  const r = v.getBoundingClientRect(), vw = v.videoWidth || r.width, vh = v.videoHeight || r.height;
  const s = Math.min(r.width / vw, r.height / vh), w = vw * s, h = vh * s;
  const ox = r.left + (r.width - w) / 2, oy = r.top + (r.height - h) / 2;
  return {x: Math.min(1, Math.max(0, (cx - ox) / w)), y: Math.min(1, Math.max(0, (cy - oy) / h))};
}
function setupControl(v) {
  let lastMove = 0;
  v.addEventListener("mousemove", e => { const n = Date.now(); if (n - lastMove < 30) return; lastMove = n; send({t:"move", ...pos(v, e.clientX, e.clientY)}); });
  v.addEventListener("mousedown", e => { if (e.button === 0) send({t:"down", ...pos(v, e.clientX, e.clientY)}); });
  v.addEventListener("mouseup", e => { if (e.button === 0) send({t:"up", ...pos(v, e.clientX, e.clientY)}); });
  v.addEventListener("contextmenu", e => { e.preventDefault(); send({t:"rclick", ...pos(v, e.clientX, e.clientY)}); });
  v.addEventListener("wheel", e => { e.preventDefault(); send({t:"scroll", dy: -Math.sign(e.deltaY) * 2}); }, {passive:false});
  let st = null, lastTap = 0;
  v.addEventListener("touchstart", e => {
    e.preventDefault(); const t = e.touches[0];
    st = {time: Date.now(), moved: false, two: e.touches.length > 1, y: t.clientY, x: t.clientX};
    if (!st.two) send({t:"move", ...pos(v, t.clientX, t.clientY)});
  }, {passive:false});
  v.addEventListener("touchmove", e => {
    e.preventDefault(); if (!st) return; const t = e.touches[0];
    if (e.touches.length > 1) { st.two = true; const dy = (st.y - t.clientY) / 15; if (Math.abs(dy) >= 1) { send({t:"scroll", dy: -Math.round(dy)}); st.y = t.clientY; } st.moved = true; return; }
    if (Math.hypot(t.clientX - st.x, t.clientY - st.y) > 8) st.moved = true;
    if (!st.two) { const n = Date.now(); if (n - lastMove > 30) { lastMove = n; send({t:"move", ...pos(v, t.clientX, t.clientY)}); } }
  }, {passive:false});
  v.addEventListener("touchend", e => {
    e.preventDefault(); if (!st || e.touches.length) return; const t = e.changedTouches[0], p = pos(v, t.clientX, t.clientY), d = Date.now() - st.time;
    if (!st.moved && !st.two) {
      if (d > 500) send({t:"rclick", ...p});
      else if (Date.now() - lastTap < 350) { send({t:"dbl", ...p}); lastTap = 0; }
      else { send({t:"click", ...p}); lastTap = Date.now(); }
    }
    st = null;
  }, {passive:false});
  $("sendTxt").onclick = () => { const s = $("txt").value; if (s) send({t:"text", s}); $("txt").value = ""; };
  document.querySelectorAll(".keys button").forEach(b => b.onclick = () => send({t:"key", k:b.dataset.k}));
}
