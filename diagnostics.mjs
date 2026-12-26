// The explicit header check sends one credential-free HEAD request to the active origin root.
// No page URL paths, cookies, redirects, response bodies or Set-Cookie values are collected.
export async function inspectOriginHeaders(expectedOrigin) {
  if(location.origin!==expectedOrigin||!['http:','https:'].includes(location.protocol))return null;
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),8000);
  try {
    const response=await fetch(location.origin+'/',{method:'HEAD',credentials:'omit',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal:controller.signal});
    if(response.type==='opaque'||response.url&&new URL(response.url).origin!==expectedOrigin)return null;
    const names=['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy','cross-origin-opener-policy','cross-origin-resource-policy','server'];
    const headers=Object.fromEntries(names.map(name=>[name,response.headers.has(name)?String(response.headers.get(name)).slice(0,500):null]));
    return {origin:location.origin,status:response.status,headers};
  }catch{return null;}finally{clearTimeout(timer);}
}
export const escapeHTML=value=>String(value??'Unavailable').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function htmlReport({hostname,generatedAt,groups}) {
  const esc=escapeHTML;
  const sections=groups.map(group=>'<section><h2>'+esc(group.title)+'</h2><table>'+group.rows.map(([key,value])=>'<tr><th>'+esc(key)+'</th><td>'+esc(value)+'</td></tr>').join('')+'</table><p>'+esc(group.note)+'</p></section>').join('');
  return '<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ROT4 Website Report</title><style>body{font:15px system-ui;color:#172b42;margin:40px auto;padding:0 24px;max-width:960px}header{background:#10213e;color:white;padding:24px;border-radius:12px}h1{margin:0}h2{color:#243e75;border-bottom:2px solid #2e78db;padding-bottom:8px}section{break-inside:avoid;margin:24px 0}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{padding:9px;border-bottom:1px solid #dae3ef;text-align:left;overflow-wrap:anywhere;white-space:pre-wrap}th{width:38%;color:#53627a}p{line-height:1.5;color:#56677f}footer{border-top:1px solid #ddd;padding:12px 0}</style><header><h1>ROT4 IT Toolbox</h1><div>Website intelligence report · '+esc(hostname)+'</div><div>Generated '+esc(generatedAt)+'</div></header><p>Observations only — not a vulnerability certification.</p>'+sections+'<footer>ROT4 Advanced Technology Solutions</footer></html>';
}
