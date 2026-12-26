export const origins = Object.freeze(['https://dns.google/*','https://ipinfo.io/*']);
export const DNS_TYPES = Object.freeze({A:1,AAAA:28,NS:2,MX:15,TXT:16});
export function clean(value,max=300) {
  return typeof value==='string' ? value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').slice(0,max).trim() : '';
}
export function publicIP(value) {
  if (typeof value!=='string'||value.length>64) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) {
    const a=value.split('.').map(Number);
    if(a.some((n,i)=>n>255||String(n)!==value.split('.')[i]))return false;
    const [x,y,z]=a;
    return !(x===0||x===10||x===127||x>=224||x===100&&y>=64&&y<=127||x===169&&y===254||x===172&&y>=16&&y<=31||x===192&&[0,168].includes(y)||x===192&&y===0&&z===2||x===192&&y===88&&z===99||x===198&&[18,19].includes(y)||x===198&&y===51&&z===100||x===203&&y===0&&z===113);
  }
  if (!/^[a-f0-9:]+$/i.test(value)||!value.includes(':'))return false;
  try{
    const host=new URL('https://['+value+']/').hostname.slice(1,-1);
    const [first,second='0']=host.split(':');
    const a=parseInt(first,16), b=parseInt(second||'0',16);
    return a>=0x2000&&a<0x4000&&a!==0x2002&&a!==0x3fff&&!(a===0x2001&&(b<0x200||b===0xdb8));
  }catch{return false;}
}
export function targetFromURL(value) {
  let u;
  try {u=new URL(value);}catch{return null;}
  if(!['http:','https:'].includes(u.protocol)||u.username||u.password)return null;
  const hostname=u.hostname.toLowerCase().replace(/\.$/,'');
  const literal=hostname.startsWith('[')?hostname.slice(1,-1):hostname;
  if(publicIP(literal))return {host:literal,scheme:u.protocol.slice(0,-1),external:true,ipLiteral:true};
  const labels=hostname.split('.');
  const reserved=['local','localhost','internal','intranet','lan','home','corp','onion','test','invalid','example','arpa','localdomain'];
  const external=hostname.length<=253&&labels.length>=2&&/^[a-z]{2,63}$|^xn--[a-z0-9-]{1,59}$/.test(labels.at(-1))&&!reserved.includes(labels.at(-1))&&labels.every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l));
  return {host:clean(hostname,253),scheme:u.protocol.slice(0,-1),external,ipLiteral:false};
}
export function dnsURL(host,type) {
  if(!Object.hasOwn(DNS_TYPES,type)) throw Error('Unsupported DNS type');
  const valid=targetFromURL('https://'+host);
  // DMARC names are generated from a validated host (not arbitrary input).
  if (!valid?.external||valid.ipLiteral||valid.host!==host) {
    if(!host.startsWith('_dmarc.'))throw Error('Invalid DNS name');
    const base=host.slice(7);const t=targetFromURL('https://'+base);
    if(type!=='TXT'||!t?.external||t.ipLiteral||t.host!==base)throw Error('Invalid DMARC name');
  }
  const url=new URL('https://dns.google/resolve');
  url.searchParams.set('name',host);url.searchParams.set('type',type);url.searchParams.set('edns_client_subnet','0.0.0.0/0');return url;
}
export function parseDNS(payload,type) {
  if(!payload||payload.Status!==0)return {status:payload?.Status===3?'NXDOMAIN':'Unavailable',records:[]};
  const records=Array.isArray(payload.Answer)?payload.Answer.slice(0,40).filter(r=>r?.type===DNS_TYPES[type]&&typeof r.data==='string').map(r=>clean(r.data,600)).filter(Boolean):[];
  return {status:'NOERROR',records:[...new Set(records)].slice(0,12)};
}
export function geoURL(ip) {
  if(!publicIP(ip))throw Error('Not public IP');
  return new URL('https://ipinfo.io/'+encodeURIComponent(ip)+'/json');
}
export function parseGeo(data,ip) {
  const canonical=v=>{try{return publicIP(v)?new URL(v.includes(':')?'https://['+v+']/':'https://'+v+'/').hostname:null;}catch{return null;}};
  if(!data||data.bogon===true||!canonical(ip)||canonical(data.ip)!==canonical(ip)) return null;
  const org=clean(data.org,160);
  return {ip,country:typeof data.country==='string'&&/^[A-Z]{2}$/.test(data.country)?data.country:'Unavailable',city:clean(data.city,100)||'Unavailable',asn:org.match(/^AS\d{1,10}\b/)?.[0]||'Unavailable',provider:org.replace(/^AS\d{1,10}\s*/,'')||'Unavailable'};
}
export async function getJSON(url,fetcher=fetch,signal) {
  if(!(url instanceof URL)||!['https://dns.google','https://ipinfo.io'].includes(url.origin)||url.username||url.password||url.hash) throw Error('Unapproved endpoint');
  if(url.origin==='https://dns.google'&&url.pathname!=='/resolve')throw Error('Unapproved path');
  if(url.origin==='https://ipinfo.io'&&(!/^\/[^/]+\/json$/.test(url.pathname)||url.search||!publicIP(decodeURIComponent(url.pathname.split('/')[1]))))throw Error('Unapproved path');
  const controller=new AbortController();const abort=()=>controller.abort();if(signal?.aborted)abort();else signal?.addEventListener('abort',abort,{once:true});const timer=setTimeout(abort,9000);
  try{
    const response=await fetcher(url.href,{credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',cache:'no-store',signal:controller.signal});
    if(!response.ok||!response.body)throw Error('Provider unavailable');
    const reader=response.body.getReader();let total=0;const chunks=[];
    try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>262144){await reader.cancel();throw Error('Response limit');}chunks.push(value);}}finally{reader.releaseLock();}
    const bytes=new Uint8Array(total);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.length;}
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  }finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);}
}
export async function lookupPublic(target,fetcher=fetch,signal) {
  if(!target?.external)throw Error('Public lookup unavailable for this address');
  if(target.ipLiteral){if(!publicIP(target.host))throw Error('Not public IP');}
  const records={};
  if(!target.ipLiteral){
    await Promise.all([...Object.keys(DNS_TYPES),'DMARC'].map(async key=>{
      try{let type=key==='DMARC'?'TXT':key;const url=dnsURL(key==='DMARC'?'_dmarc.'+target.host:target.host,type);records[key]=parseDNS(await getJSON(url,fetcher,signal),type);}catch{records[key]={status:'Unavailable',records:[]};}
    }));
  }
  if(signal?.aborted)throw Error('Cancelled');
  const ips=target.ipLiteral?[target.host]:[...(records.A?.records??[]),...(records.AAAA?.records??[])].filter(publicIP);
  const unique=[...new Set(ips)];const chosen=[unique.find(ip=>!ip.includes(':')),unique.find(ip=>ip.includes(':'))].filter(Boolean);
  const geo=await Promise.all(chosen.map(async ip=>{try{return parseGeo(await getJSON(geoURL(ip),fetcher,signal),ip)??{ip,country:'Unavailable',city:'Unavailable',asn:'Unavailable',provider:'Unavailable'};}catch{return {ip,country:'Unavailable',city:'Unavailable',asn:'Unavailable',provider:'Unavailable'};}}));
  return {records,ips:unique,geo,source:'Google Public DNS + IPinfo public API',scope:'DNS answers for exact hostname; not the observed connection IP. IP geolocation and network organization are estimates; CDN, anycast, proxy or VPN may obscure origin.'};
}
