// #214 prototype. Every value is invented. No device, file or network collectors.
const $=id=>document.getElementById(id)
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const paths={
  pc:'M3 4h18v13H3z M8 21h8 M12 17v4',
  desk:'M3 3h7v8H3z M14 3h7v5h-7z M3 15h7v6H3z M14 12h7v9h-7z',
  check:'M4 12l5 5L20 6',
  arrow:'M4 12h16m-7-7 7 7-7 7',
  back:'M20 12H4m7-7-7 7 7 7',
  file:'M5 2h9l5 5v15H5z M14 2v6h5 M9 12h6m-6 4h6',
  lock:'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
  shield:'M12 2 3.5 5v6q0 7 8.5 11 8.5-4 8.5-11V5z M8 11l3 3 5-5',
  play:'M6 3v18l15-9z',
  net:'M2 8a15 15 0 0 1 20 0 M5 12a10 10 0 0 1 14 0 M8 16a6 6 0 0 1 8 0 M12 20v-.1',
  options:'M4 7h5m4 0h7M11 5a2 2 0 1 0 .001 4A2 2 0 1 0 11 5 M4 17h10m4 0h2 M16 15a2 2 0 1 0 .001 4A2 2 0 1 0 16 15',
  clock:'M12 2a10 10 0 1 0 .01 0M12 6v6l4 2',
  close:'M6 6l12 12M18 6 6 18',
  out:'M12 3v12m-5-5 5 5 5-5 M4 15v6h16v-6',
  print:'M6 9V3h12v6 M6 17H3V9h18v8h-3 M6 14h12v7H6z M17 12h1',
  info:'M12 2a10 10 0 1 0 .01 0 M12 11v6 M12 7v.3',
  user:'M12 3a4 4 0 1 0 .01 0M4 21v-2a8 6 0 0 1 16 0v2',
  redo:'M4 4v6h6 M4 10a8.5 8.5 0 1 1 0 6',
  warn:'M12 3 2 21h20z M12 9v5m0 3v.2',
  search:'M10 3a7 7 0 1 0 0.01 0M15 15l6 6',
  pin:'M12 22S4 15 4 10a8 8 0 0 1 16 0c0 5-8 12-8 12z M12 7a3 3 0 1 0 .01 0',
  layers:'M2 7l10-5 10 5-10 5z M2 12l10 5 10-5M2 17l10 5 10-5',
  step:'M3 12h18 M14 5l7 7-7 7',
  globe:'M12 2a10 10 0 1 0 .01 0 M2 12h20 M12 2c-6 5-6 15 0 20 6-5 6-15 0-20z'
}
const icon=(id,w=19)=>`<svg aria-hidden="true" width="${w}" height="${w}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[id]}"/></svg>`
const brand=`<div class="brand row"><span class="mark">${icon('pc',23)}</span>WIN-PCInfo</div>`
const opts=(list,chosen)=>list.map((v,i)=>`<option value="${i}" ${chosen==i?'selected':''}>${esc(v)}</option>`).join('')
const button=(act,label,css='',sym='')=>`<button type="button" data-act="${act}" class="${css}">${sym?icon(sym):''}${label}</button>`
const choose=(key,both)=>both[key==='es'?1:0]
const words=key=>(en,es)=>choose(key,[en,es])
function circumstances(t){return [t('Unspecified','Sin especificar'),t('At the office','En la oficina'),t('At home','En casa'),t('Branch office','Sucursal'),t('Using corporate VPN','Con VPN corporativa'),t('Off corporate VPN','Sin VPN corporativa')]}
function areas(t){return [t('Overview','Resumen'),t('Device & Windows','Dispositivo y Windows'),t('Identity & access','Identidad y acceso'),t('Management','Administración'),t('Endpoint security','Seguridad del equipo'),t('Applications','Aplicaciones'),t('Resources','Recursos'),t('Connectivity','Conectividad'),t('Certificates','Certificados'),t('Migration plan','Plan de migración'),t('Evidence','Evidencia')]}
const reports=['Guide','Console','Timeline']
