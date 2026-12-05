"use strict";
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => Object.assign(document.createElement(tag), {textContent: text, className: cls || ""});
function replace(node, ...children) {
  node.textContent = "";
  node.append(...children);
}
const token = location.hash.slice(1);
if (token && /^[\w-]{32,100}$/.test(token)) {
  sessionStorage.setItem("rz-session", token);
  history.replaceState(null, "", "/");
}
let selected, offset = 0;
async function api(path, options = {}) {
  const headers = {...options.headers, Authorization: "Bearer " + (sessionStorage.getItem("rz-session") || "")};
  const res = await fetch(path, {...options, headers});
  const data = await res.json();
  if (!res.ok) throw Error(data.error || "Local request failed.");
  return data;
}
const notify = error => { $("status").textContent = error.message || String(error); };
const labels = {new:"New", observed:"Still observed", returned:"Returned", cleared:"Cleared in file", unverified:"Coverage lost"};
const rank = {Critical:0, High:1, Medium:2};
function display(scan) {
  selected = scan;
  $("export").disabled = false;
  $("title").textContent = scan.project + " / scan " + scan.id;
  const groups = Object.values(scan.groups);
  const facts = el("div", "", "facts");
  for (const [count, text] of [[groups.filter(g=>g.count>0).length,"Open findings"],[groups.filter(g=>g.state==="cleared").length,"Cleared groups"],[groups.filter(g=>g.state==="unverified").length,"Unverified"],[Object.keys(scan.coverage).length,"Files examined"]]) {
    const f=el("div","","fact"); f.append(el("strong",count),el("span",text)); facts.append(f);
  }
  replace($("summary"), facts, el("p", scan.created + " · SHA-256 " + scan.digest.slice(0,16) + "…", "meta"));
  const list = $("findings"); replace(list);
  if (!groups.length) list.append(el("p", "No matching findings in the covered checks."));
  const priority = g => rank[scan.rulebook?.[g.rule]?.severity] ?? 3;
  const stateOrder = g => g.count ? 0 : g.state === "unverified" ? 1 : 2;
  for (const g of groups.sort((a,b)=>stateOrder(a)-stateOrder(b)||priority(a)-priority(b)||a.path.localeCompare(b.path))) {
    const {severity,title,evidence,remediation,reference} = scan.rulebook?.[g.rule] || {
      severity:"Unrecorded", title:g.rule, evidence:"This saved scan has no rule description.",
      remediation:"Consult the rule in the recorded engine version."
    };
    const row=el("details","","finding"), head=el("summary","");
    head.append(el("b",title),el("span",severity + " · " + labels[g.state],"chip"));
    head.append(el("div",g.path + (g.lines.length ? " · L" + g.lines.join(", ") : "") + " · " + g.rule,"meta"));
    const body=el("div","");
    body.append(el("p", g.count ? evidence : g.state==="cleared" ? "This rule ran on the same path and no longer matched." : "The current scan could not recheck this rule on the original path."),
                el("p","Next step · " + remediation));
    if(reference && /^https:\/\/github\.com\/advisories\/GHSA-[a-z0-9-]+$/.test(reference)) {
      const link=el("a","Read the advisory"); link.href=reference; link.target="_blank"; link.rel="noreferrer noopener"; body.append(link);
    }
    row.append(head,body); list.append(row);
  }
  replace($("notes"), el("h3","Coverage"),el("p", scan.skipped+" excluded or unsupported files. Checks that covered at least one file: "+([...new Set(Object.values(scan.coverage).flat())].sort().join(", ") || "none")+"."));
  if (scan.disabled?.length) $("notes").append(el("p","Disabled by operator: "+scan.disabled.join(", ")));
  scan.notes.forEach(([p,n])=>$("notes").append(el("p",p+" — "+n,"meta")));
  document.querySelectorAll(".history-button").forEach(b=>b.setAttribute("aria-current", String(Number(b.dataset.id)===scan.id)));
}
async function historyPage() {
  const scans=await api("/api/scans?offset="+offset), panel=$("history");
  replace(panel); if(!scans.length) panel.textContent="No scans on this page.";
  for(const s of scans) {
    const b=el("button","#"+s.id+"  "+s.project,"history-button"); b.dataset.id=s.id;
    b.setAttribute("aria-current",String(selected?.id===s.id));
    b.onclick=()=>api("/api/scans/"+s.id).then(display).catch(notify); panel.append(b);
  }
  $("prev").disabled=offset===0; $("next").disabled=scans.length<50;
  return scans;
}
$("prev").onclick=()=>{offset=Math.max(0,offset-50);historyPage().catch(notify);};
$("next").onclick=()=>{offset+=50;historyPage().catch(notify);};
document.querySelector("form").onsubmit=async e=>{
  e.preventDefault(); const form=e.currentTarget, button=form.querySelector("button");
  const file=form.archive.files[0]; if (!file || file.size>8388608) return notify("Select a ZIP up to 8 MiB.");
  button.disabled=true; $("status").textContent="Examining archive in an isolated worker…";
  try {const result=await api("/api/scans",{method:"POST", headers:{"Content-Type":"application/zip","X-Project":form.project.value,"X-Strip-Root":form.strip.checked?"yes":"no"},body:file});
    display(result); offset=0; await historyPage(); $("status").textContent="Assessment saved."; }
  catch(error){notify(error);} finally {button.disabled=false;}
};
$("export").onclick=async()=>{
  const scan=selected, format=$("format").value.toLowerCase();
  try {
    const response=await fetch("/api/scans/"+scan.id+"/export?format="+format,
      {headers:{Authorization:"Bearer "+(sessionStorage.getItem("rz-session") || "")}});
    if(!response.ok)throw Error("Report export failed ("+response.status+").");
    const url=URL.createObjectURL(await response.blob());
    const link=el("a","");link.href=url;link.download=scan.project+"-scan-"+scan.id+"."+format;
    link.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
  } catch(error){notify(error);}
};
(async()=>{
 const scans=await historyPage();if(scans.length)display(await api("/api/scans/"+scans[0].id));})().catch(notify);
