"use strict";
const el = id => document.getElementById(id);
const node = (tag, text) => Object.assign(document.createElement(tag), {textContent: text || ""});
let selected = "", request = 0, objectURL, loading = false, dispatching = false, pendingUntil = 0;
const OFFLINE = "Can't reach the Tracker app on this computer; its window may have been closed. Run " +
  "Open Tracker.cmd, then try again. Your edits on this page are still here.";
async function send(path, options) {
  let response;
  try { response = await fetch(path, options); }
  catch { throw Error(OFFLINE); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(data.error || "Request failed");
  return data;
}
const get = (path, method = "GET") => send(path, {method});
function inline(parent, text) {
  const pattern = /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)|\x60([^\x60]+)\x60/g;
  let start = 0;
  for (const m of text.matchAll(pattern)) {
    parent.append(text.slice(start, m.index));
    if (m[2]) {
      const a = node("a", m[1]);
      a.href = m[2]; a.target = "_blank"; a.rel = "noopener noreferrer";
      parent.append(a);
    } else parent.append(node("code", m[3]));
    start = m.index + m[0].length;
  }
  parent.append(text.slice(start));
}
function render(text) {
  const root = el("reader");
  root.replaceChildren();
  let table;
  for (const line of text.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, "").split(/\r?\n/)) {
    if (line.startsWith("|")) {
      if (/^\|[\s|:-]+$/.test(line)) continue;
      const first = !table;
      if (first) {
        const wrap = node("div"); wrap.className = "tables";
        table = node("table"); wrap.append(table); root.append(wrap);
      }
      const row = table.insertRow();
      for (const field of line.slice(1,-1).split(/(?<!\\)\|/)) {
        const cell = node(first ? "th" : "td"); inline(cell, field.trim()); row.append(cell);
      }
    } else {
      table = null;
      if (!line.trim()) continue;
      const level = line.startsWith("### ") ? 4 : line.startsWith("## ") ? 3 : 0;
      const p = node(level ? "h" + level : "p");
      if (line.startsWith("[ANALYST WRITES]")) p.className = "placeholder";
      inline(p, level ? line.slice(level) : line.replace(/^- /,"• ")); root.append(p);
    }
  }
}
async function select(r) {
  selected = r.id;
  const n = ++request;
  el("title").textContent = r.title; el("reader").textContent = "Loading report…";
  el("download").hidden = true;
  for (const b of el("reports").children) b.classList.toggle("active", b.dataset.id === r.id);
  try {
    const {text} = await get("/report/"+r.id);
    if (n !== request) return;
    render(text);
    if (objectURL) URL.revokeObjectURL(objectURL);
    objectURL = URL.createObjectURL(new Blob([text], {type:"text/markdown"}));
    Object.assign(el("download"), {href:objectURL, download:r.title.replace(/[^\w-]+/g,"-")+".md", hidden:false});
  } catch (err) { if (n === request) el("reader").textContent = err.message; }
}
async function refresh() {
  if (loading) return;
  loading = true;
  try {
    const {reports, runs} = await get("/overview");
    el("reports").replaceChildren(); el("runs").replaceChildren();
    for (const r of reports) {
      const b = node("button",r.title); b.className = "item"; b.dataset.id = r.id;
      b.classList.toggle("active", selected === r.id);
      b.append(node("small",r.kind + (r.created ? " · "+new Date(r.created).toLocaleDateString() : "")));
      b.onclick = () => select(r); el("reports").append(b);
    }
    if (!reports.length) el("reports").textContent = "No drafts available yet.";
    for (const r of runs) {
      const a = node("a",r.workflowName); a.href = r.url; a.target = "_blank"; a.rel="noopener";
      a.append(node("small",(r.conclusion || r.status).replaceAll("_"," ")+" · "+new Date(r.createdAt).toLocaleString()));
      el("runs").append(a);
    }
    if (!selected && reports.length) select(reports[0]);
    if (!dispatching && Date.now() > pendingUntil)
      el("msg").textContent = "Updated "+new Date().toLocaleTimeString()+" · "+reports.length+" available reports";
  } catch(err) { el("msg").textContent = err.message; }
  finally { loading = false; }
}
el("refresh").onclick = refresh;
for (const b of document.querySelectorAll("[data-job]")) b.onclick = async () => {
  if (dispatching) return;
  dispatching = true;
  const buttons = document.querySelectorAll("[data-job]");
  buttons.forEach(x=>x.disabled=true); el("msg").textContent="Requesting run…";
  try {
    await get("/run/"+b.dataset.job,"POST");
    el("msg").textContent = "Run requested. Recent runs and reports refresh automatically.";
    pendingUntil = Date.now()+20000; await refresh();
  } catch(err) {el("msg").textContent=err.message;}
  finally {dispatching=false; buttons.forEach(x=>x.disabled=false);}
};
refresh(); setInterval(()=>{if (!document.hidden) refresh();},20000);

let termsSha = "";
function showTerms(data) {
  termsSha = data.sha;
  el("currentGroup").textContent = " · " + data.group_name;
  el("groupName").value = data.group_name;
  el("aliases").value = data.aliases.join("\n");
}
function lockTerms(busy) {
  for (const id of ["groupName","aliases","saveTerms"]) el(id).disabled = busy || !termsSha;
  el("reloadTerms").disabled = busy;
}
async function loadTerms() {
  lockTerms(true);
  try {
    showTerms(await get("/terms"));
    el("termStatus").textContent = "";
  } catch (err) { el("termStatus").textContent = err.message; }
  finally { lockTerms(false); }
}
el("termForm").oninput = () => { el("termStatus").textContent = "Unsaved changes"; };
el("reloadTerms").onclick = loadTerms;
el("termForm").onsubmit = async event => {
  event.preventDefault();
  const data = {sha:termsSha, group_name:el("groupName").value.trim(),
    aliases:el("aliases").value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean)};
  lockTerms(true);
  try {
    showTerms(await send("/terms", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(data)}));
    el("termStatus").textContent = "Saved on GitHub. Future collections will use these terms.";
  } catch (err) { el("termStatus").textContent = err.message; }
  finally { lockTerms(false); }
};
loadTerms();
