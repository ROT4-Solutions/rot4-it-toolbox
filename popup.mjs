import {origins,targetFromURL,clean,lookupPublic} from './model.mjs';
import {inspectPage} from './inspect.mjs';
const $=id=>document.getElementById(id);
let target=null, page=null, net=null, lookupState='Not enabled', activeSection='hosting', report=null, requestID=0, lookupController=null;
const sections=[
['hosting','IP','Hosting & server'],['dns','DNS','DNS records'],['mail','MAIL','Email security indicators'],['tech','WEB','Technology stack'],['security','SEC','Security observations'],['seo','SEO','Page & SEO'],['performance','PERF','Performance & privacy']
];
const views=new Map();
const val=(x,fallback='Unavailable')=>typeof x==='number'&&Number.isFinite(x)&&x>=0?String(x):typeof x==='string'&&clean(x)?x.split('\n').slice(0,16).map(v=>clean(v,600)).join('\n').slice(0,2500):fallback;
const list=x=>Array.isArray(x)&&x.length?x.slice(0,12).map(v=>val(v)).join('\n'):'None observed';
function setOpen(key){activeSection=key;for(const [name,v] of views){const open=name===key;v.button.setAttribute('aria-expanded',String(open));v.panel.hidden=!open;}}
for(const [key,short,title] of sections){
  const section=document.createElement('section');section.className='section';
  const heading=document.createElement('h2');heading.className='section-heading';
  const button=document.createElement('button');button.type='button';button.className='section-button';button.id='heading-'+key;button.setAttribute('aria-controls','panel-'+key);
  const label=document.createElement('span');label.className='number';label.textContent=short;label.setAttribute('aria-hidden','true');
  const txt=document.createElement('span');txt.textContent=title;
  const arrow=document.createElement('span');arrow.className='chevron';arrow.textContent='⌄';arrow.setAttribute('aria-hidden','true');
  button.append(label,txt,arrow);heading.append(button);
  const panel=document.createElement('div');panel.className='details';panel.id='panel-'+key;panel.setAttribute('aria-labelledby',button.id);panel.setAttribute('role','region');
  const dl=document.createElement('dl'),note=document.createElement('p');note.className='status-note';panel.append(dl,note);
  section.append(heading,panel);$('sections').append(section);views.set(key,{button,panel,dl,note});
  button.addEventListener('click',()=>setOpen(activeSection===key?null:key));
}
setOpen(activeSection);
const countryName=code=>{try{return /^[A-Z]{2}$/.test(code)?new Intl.DisplayNames(['en'],{type:'region'}).of(code)+' ('+code+')':code;}catch{return code;}};
const dns=(k)=>net?.records[k]?net.records[k].status==='NOERROR'?list(net.records[k].records):net.records[k].status:lookupState;
function rows(key,items,label=''){const v=views.get(key);v.dl.replaceChildren(...items.map(([name,value])=>{const row=document.createElement('div');row.className='detail-row';const dt=document.createElement('dt');dt.textContent=name;const dd=document.createElement('dd');dd.textContent=val(value);row.append(dt,dd);return row;}));v.note.textContent=label;}
function draw(){
  const p=page||{}, g=net?.geo??[];
  rows('hosting',[['Hostname',target?.host],['IPv4 / IPv6',net?list(net.ips):lookupState],...g.flatMap(x=>[['Lookup IP',x.ip],['Country (approx.)',countryName(x.country)],['City (estimate)',x.city],['Network organization',x.provider],['ASN',x.asn]]),...(!g.length?[['Country / provider',lookupState]]:[])],net?.scope||'Public DNS can differ from the browser connection. IPinfo location is approximate, and CDN or anycast can hide the origin.');
  rows('dns',[['DNS query',target?.host],['A records',dns('A')],['AAAA records',dns('AAAA')],['NS records',dns('NS')],['MX records',dns('MX')],['TXT records',dns('TXT')]],'Exact hostname only; an empty answer does not establish parent-domain configuration.');
  const txt=net?.records.TXT,dm=net?.records.DMARC;
  rows('mail',[['SPF publication',txt?.status==='NOERROR'?list(txt.records.filter(x=>/^"?v=spf1\b/i.test(x))):lookupState],['DMARC publication',dm?.status==='NOERROR'?list(dm.records.filter(x=>/^"?v=DMARC1\b/i.test(x))):lookupState],['DKIM','Selector required — not tested']], 'Publication indicators only; no email delivery or signature validation. Exact hostname, not inferred parent domain.');
  rows('tech',[['Observed indicators',page?list(p.technology):'Page inspection unavailable'],['Script elements',p.scripts]],'Heuristic markers from page markup; absence does not rule out a technology.');
  rows('security',[['Page scheme',target?.scheme?.toUpperCase()],['HTTP form actions (sample)',p.insecureForms],['HTTP script references (sample)',p.mixed],['CSP meta tag',page?(p.cspMeta?'Present':'Not observed'):'Unavailable'],['Response headers','Not captured'],['TLS certificate details','Not assessed']], 'No active scanning, cookie values, password fields, certificate diagnostics or response-header claims.');
  rows('seo',[['Page title',p.title],['Meta description',p.description],['Robots',p.robots],['Canonical element',page?(p.canonicalPresent?'Present':'Not observed'):'Unavailable'],['H1 count',p.h1],['Images',p.images],['Images missing alt (sample)',p.noAlt],['Links',p.links]],'Markup observations; not a search-ranking score.');
  rows('performance',[['TTFB (ms)',p.timing?.ttfbMs],['DOM ready (ms)',p.timing?.domMs||undefined],['Load event (ms)',p.timing?.loadMs||undefined],['External script hostnames',page?list(p.thirdParty):'Unavailable']], 'Page Navigation Timing; 0 or unavailable may mean not finished. External script hosts are not automatically trackers.');
  report=target?{version:'1.0.0',generatedAt:new Date().toISOString(),target,page,publicLookup:net,lookupState}:null;$('export').disabled=!report;
}
function sanitizePage(data){
  if(!data||typeof data!=='object')return null;
  const out={};for(const k of ['title','description','robots'])out[k]=clean(data[k],350);
  for(const k of ['h1','images','noAlt','links','httpLinks','forms','insecureForms','scripts','mixed'])out[k]=Number.isSafeInteger(data[k])&&data[k]>=0?data[k]:null;
  for(const k of ['canonicalPresent','cspMeta','limited'])out[k]=data[k]===true;
  for(const k of ['thirdParty','technology'])out[k]=Array.isArray(data[k])?data[k].slice(0,50).map(v=>clean(v,150)).filter(Boolean):[];
  out.timing={};for(const k of ['domMs','loadMs','ttfbMs'])out.timing[k]=Number.isFinite(data.timing?.[k])&&data.timing[k]>=0?Math.round(data.timing[k]):null;
  return out;
}
async function runLookup(){const id=++requestID;lookupController?.abort();lookupController=new AbortController();net=null;lookupState='Querying providers…';draw();try{const result=await lookupPublic(target,fetch,lookupController.signal);if(id!==requestID)return;net=result;lookupState='Unavailable';$('status').textContent='Public lookup finished';}catch{if(id!==requestID)return;lookupState='Provider unavailable';$('status').textContent='Public lookup unavailable';}draw();}
async function init(){
  try{const [tab]=await chrome.tabs.query({active:true,currentWindow:true});target=targetFromURL(tab?.url);
    if(!target){$('host').textContent='Unsupported page';$('status').textContent='Open an HTTP(S) website';draw();return;}
    $('host').textContent=target.host;$('protocol').textContent=target.scheme.toUpperCase();draw();
    const inspectPromise=chrome.scripting.executeScript({target:{tabId:tab.id},func:inspectPage});
    // A stale navigation must not be associated with another host.
    try{const [result]=await inspectPromise;const data=result?.result;if(data?.host?.toLowerCase().replace(/\.$/,'').replace(/^\[|\]$/g,'')===target.host&&data.scheme===target.scheme)page=sanitizePage(data);}catch{}
    $('status').textContent=page?'Page inspected':'Page inspection unavailable';
    if(target.external){const allowed=await chrome.permissions.contains({origins:[...origins]});$('consent').hidden=allowed;$('disable').hidden=!allowed;if(allowed)await runLookup();}
    else lookupState='Private or unsupported hostname — no external query';
    draw();
  }catch{$('status').textContent='Could not inspect active tab';draw();}
}
$('enable').addEventListener('click',async()=>{
  if(!target?.external)return;
  try{const granted=await chrome.permissions.request({origins:[...origins]});if(!granted){$('status').textContent='Public lookup not enabled';return;}$('consent').hidden=true;$('disable').hidden=false;await runLookup();}catch{$('status').textContent='Permission unavailable';}
});
$('disable').addEventListener('click',async()=>{++requestID;lookupController?.abort();try{await chrome.permissions.remove({origins:[...origins]});if(await chrome.permissions.contains({origins:[...origins]}))throw Error('Permission retained');}catch{$('status').textContent='Could not revoke permissions — retry or use Chrome settings';return;}net=null;lookupState='Not enabled';$('consent').hidden=!target?.external;$('disable').hidden=true;$('status').textContent='Public lookup disabled';draw();});
$('export').addEventListener('click',()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='rot4-site-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
draw();init();
