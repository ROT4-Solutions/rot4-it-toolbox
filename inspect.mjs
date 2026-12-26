// Runs in Chrome's isolated world. No credentials, cookie values, body text, form values or full resource URLs returned.
export function inspectPage() {
  const trim=(s,max=200)=>typeof s==='string'?s.slice(0,max):'';
  const meta=(key,attr='name')=>trim(document.querySelector('meta['+attr+'="'+key+'"]')?.content,350);
  const forms=document.forms, imgs=document.images, links=document.links;
  const cap=1000;
  let insecureForms=0, noAlt=0, httpLinks=0, mixed=0;
  const thirdParty=new Set(), tech=new Set();
  const generator=meta('generator');
  for(const [name,pattern] of [['WordPress',/wordpress/i],['Joomla',/joomla/i],['Drupal',/drupal/i],['Shopify',/shopify/i]])if(pattern.test(generator))tech.add(name);
  const scripts=document.scripts;
  for(let i=0;i<Math.min(scripts.length,cap);i++){
    const value=scripts[i].getAttribute('src');if(!value)continue;
    try{const u=new URL(value,document.baseURI);if(!['http:','https:'].includes(u.protocol))continue;if(u.origin!==location.origin&&thirdParty.size<50)thirdParty.add(u.hostname);if(location.protocol==='https:'&&u.protocol==='http:')mixed++;const path=u.pathname.toLowerCase();if(/wp-(?:content|includes)\//.test(path))tech.add('WordPress');if(/\/media\/system\//.test(path))tech.add('Joomla indicator');if(/\/_next\//.test(path))tech.add('Next.js');if(/jquery(?:[-.\/]|$)/.test(path))tech.add('jQuery');}catch{}
  }
  for(let i=0;i<Math.min(forms.length,cap);i++){try{const u=new URL(forms[i].getAttribute('action')||location.href,document.baseURI);if(u.protocol==='http:')insecureForms++;}catch{}}
  for(let i=0;i<Math.min(imgs.length,cap);i++)if(!imgs[i].hasAttribute('alt'))noAlt++;
  for(let i=0;i<Math.min(links.length,cap);i++){try{if(new URL(links[i].href).protocol==='http:')httpLinks++;}catch{}}
  const nav=performance.getEntriesByType('navigation')[0];
  const resources=performance.getEntriesByType('resource').slice(0,2000);
  const resourceCount=resources.length;
  const transferred=resources.reduce((total,r)=>total+(Number.isFinite(r.transferSize)?r.transferSize:0),0);
  const secureContext=window.isSecureContext;const timing=nav?{domMs:Math.round(nav.domContentLoadedEventEnd),loadMs:Math.round(nav.loadEventEnd),ttfbMs:Math.round(nav.responseStart)}:null;
  return {resourceCount,transferred,secureContext,host:location.hostname,scheme:location.protocol.slice(0,-1),title:trim(document.title,200),description:meta('description'),robots:meta('robots'),canonicalPresent:!!document.querySelector('link[rel="canonical"]'),h1:document.getElementsByTagName('h1').length,images:imgs.length,noAlt,links:links.length,httpLinks,forms:forms.length,insecureForms,scripts:scripts.length,mixed,thirdParty:[...thirdParty],technology:[...tech],cspMeta:!!document.querySelector('meta[http-equiv="Content-Security-Policy" i]'),timing,limited:[forms.length,imgs.length,links.length,scripts.length].some(n=>n>cap)};
}
