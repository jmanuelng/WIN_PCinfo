// One route, three throwaway alternatives. No OS operations or external data.
let variant=(new URLSearchParams(location.hash.slice(1)).get('variant')||new URLSearchParams(location.search).get('variant')||'A').toUpperCase()
if(!['A','B','C'].includes(variant))variant='A'
let lang=navigator.language.startsWith('es')?'es':'en',t=words(lang)
let state,clock
function fresh(native=false){
  state={native,net:true,place:0,language:lang,admin:true,recipient:false,folder:0,stage:0,elapsed:0,dialog:'',opened:false,technical:false,exported:false}
}
fresh()
function wordsForRun(){
  return {
    steps:[t('Welcome','Inicio'),t('Options','Opciones'),t('Review','Revisión'),t('Assessment','Evaluación'),t('Results','Resultados')],
    stages:[t('Check this PC','Evaluar este equipo'),t('Choose your options','Elegir opciones'),t('Review before starting','Revisar antes de iniciar'),t('Checking your PC','Evaluando el equipo'),t('Your results are ready','Resultados disponibles'),t('This copy is unsigned','Esta copia no está firmada'),t('Assessment cancelled','Evaluación cancelada'),t('Assessment declined','Evaluación rechazada')],
    devices:[t('Finance laptop','Portátil de finanzas'),t('Studio laptop','Portátil de diseño')],
    labels:[t('Device & Windows','Equipo y Windows'),t('Identity & management','Identidad y administración'),t('Endpoint protection','Protección del equipo'),t('Apps & resources','Aplicaciones y recursos'),t('Network & certificates','Red y certificados'),t('Protecting results','Protegiendo resultados')],
    folders:[t('Private Documents','Documentos privados'),t('Private work folder','Carpeta privada de trabajo')],
    places:circumstances(t),
    network:state.net?t('Microsoft connectivity','Conectividad de Microsoft'):t('Local Only','Solo local'),
    recipient:state.recipient?t('You + IT consultant','Tú y el consultor de TI'):t('Only you','Solo tú'),
    device:state.native?t('Studio laptop','Portátil de diseño'):t('Finance laptop','Portátil de finanzas'),
    os:state.native?'Windows 11 Enterprise':'Windows 10 Enterprise'
  }
}
const languages=['English','Español']
const timeString=n=>'0:'+String(n).padStart(2,'0')
const select=(key,list,index,title,cls='')=>`<select id="${key}" class="${cls}" aria-label="${title}">${opts(list,index)}</select>`
function scenarioBar(){
  const names=[t('Guide','Guía'),t('Console','Consola'),t('Timeline','Cronología')]
  return `<aside class="prototypebar row" aria-label="${t('Prototype controls','Controles del prototipo')}">
    <div class="row switcher">${button('prev','<span aria-hidden="true">←</span><span class="sr">'+t('Previous design','Diseño anterior')+'</span>')}
      <b>${variant} · ${names['ABC'.indexOf(variant)]}</b>
      ${button('next','<span aria-hidden="true">→</span><span class="sr">'+t('Next design','Siguiente diseño')+'</span>')}</div>
    ${select('case',[t('Hybrid · Win 10','Híbrido · Win 10'),t('Entra · Win 11','Entra · Win 11'),t('Unsigned copy','Copia sin firma')],state.stage===5?2:+state.native,t('Sample case','Caso ficticio'),'compact')}
    ${state.report?button('backToApp',t('App','Aplicación')):state.stage<3?button('sample',t('Sample report','Informe de ejemplo')):''}
    ${button('reset',t('Restart','Reiniciar'),'','redo')}
  </aside>`
}
function glass(){
  return `<svg class="illustration" viewBox="0 0 420 295" aria-hidden="true">
   <defs><linearGradient id="pane" x2=".8" y2="1"><stop stop-color="#d3f0ff"/><stop offset="1" stop-color="#63b2ff"/></linearGradient><linearGradient id="ocean" x2="1" y2=".6"><stop stop-color="#2e9eff"/><stop offset="1" stop-color="#1944ad"/></linearGradient></defs>
   <g fill="none" stroke="#bce0ff" opacity=".48" stroke-dasharray="3 5"><ellipse cx="202" cy="160" rx="191" ry="115"/><ellipse cx="195" cy="149" rx="166" ry="132"/></g>
   <circle cx="388" cy="136" r="6" fill="#ccedff"/><circle cx="43" cy="94" r="5" fill="#ccedff"/>
   <g transform="translate(41 54) skewY(-6)">
     <rect x="17" y="6" rx="16" width="270" height="181" fill="#0f3385" stroke="#627ece" stroke-width="3"/>
     <rect x="23" y="1" rx="15" width="270" height="180" fill="#c7e3ff"/>
     <rect x="30" y="8" rx="9" width="256" height="165" fill="url(#pane)"/>
     <path d="M30 136 Q135 166 162 84 T286 62 V163 Q286 173 276 173H39Q30 173 30 164" fill="url(#ocean)"/>
     <path d="M30 90 Q100 165 165 97 T286 98 V163Q286 173 276 173H39Q30 173 30 164" fill="#216cf0" opacity=".64"/>
     <path d="M93 56h45v44H93zm51 0h45v44h-45zm-51 50h45v44H93zm51 0h45v44h-45z" fill="#f4fbff" opacity=".98" transform="translate(25 10) scale(.83)"/>
     <path d="M17 184h276l37 29h-285l-34-22z" fill="#e7f4ff"/><path d="M11 191l34 22h285l-6 7H46a11 11 0 0 1-8-3l-27-20z" fill="#739ae3"/>
     <path d="M56 187h225l19 13H76z" fill="#a4c7f9"/>
   </g>
   <g transform="translate(256 126)"><path d="M52 0 110 19V59Q110 107 52 134Q-6 107-6 59V19Z" fill="#144099" opacity=".6" transform="translate(1 7)"/><path d="M52 0 110 19V59Q110 107 52 134Q-6 107-6 59V19Z" fill="#eaf7ff"/>
    <path d="M52 10 100 26V58Q100 99 52 123Q4 99 4 58V26Z" fill="url(#ocean)"/>
    <path d="M52 10 100 26V58Q100 99 52 123Z" fill="#0140bd" opacity=".4"/>
    <path d="m29 60 16 16 34-35" stroke="#fff" stroke-width="10" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
   </g>
  </svg>`
}
function header(){
  return `<header class="appbar row spread">${brand}<div class="row"><span class="pill">${t('Prototype · fictional PC','Prototipo · equipo ficticio')}</span>${select('uilang',languages,+(lang==='es'),t('App language','Idioma de la aplicación'),'compact')}</div></header>`
}
function options(d){
  const field=(id,title,list,index,sym)=>`<label class="field"><span class="row">${icon(sym)}${title}</span>${select(id,list,index,title)}</label>`
  return `<div class="stack opts">
    <label class="field network"><span><b>${t('Check Microsoft connectivity','Probar conectividad de Microsoft')}</b>
      <small>${t('Turn off for Local Only. No tests run until approval.','Desactivar para Solo local. No se inicia sin aprobación.')}</small></span>
      <input type="checkbox" role="switch" id="net" ${state.net?'checked':''}></label>
    ${field('place',t('Work setting (optional)','Entorno (opcional)'),d.places,state.place,'pin')}
    ${field('rlang',t('Report language','Idioma del informe'),languages,+(state.language==='es'),'globe')}
    ${field('folder',t('Save results in','Guardar resultados en'),d.folders,state.folder,'file')}
    ${field('recipient',t('Who can open it?','¿Quién puede abrirlo?'),[t('Only you','Solo tú'),t('You + IT consultant','Tú y el consultor de TI')],+state.recipient,'lock')}
    <small>${state.recipient?t('The example consultant has a verified recipient profile. Nothing is sent automatically.','El consultor ficticio tiene un perfil verificado. No se envía nada automáticamente.'):t('Results are encrypted for your Windows account.','Resultados cifrados para tu cuenta de Windows.')}</small>
  </div>`
}
function review(d){
  return `<div class="review">
    ${[
      ['desk',t('Read-only checks','Comprobaciones de solo lectura'),t('Device, accounts, policies, security, apps, mapped resources, network and certificate details. No passwords or document contents.','Equipo, cuentas, directivas, seguridad, aplicaciones, recursos, red y certificados. Sin contraseñas ni contenido de documentos.')],
      ['net',d.network,state.net?t('DNS and secure connections to Microsoft sign-in (user) and Intune enrollment (SYSTEM if allowed). No files or credentials sent.','DNS y conexiones seguras al inicio de sesión de Microsoft (usuario) e inscripción de Intune (SYSTEM si se autoriza). Sin enviar archivos ni credenciales.'):t('No outbound requests. Service access will remain untested.','Sin solicitudes salientes. El acceso a servicios quedará sin evaluar.')],
      ['shield',t('Optional administrator access','Acceso de administrador opcional'),t('The next prompt is simulated. You can decline and continue with fewer checks.','El siguiente aviso es simulado. Puedes rechazarlo y continuar con menos comprobaciones.')],
      ['lock',d.recipient,d.folders[state.folder]+' · '+languages[+(state.language==='es')]+' · '+t('Encrypted package','Paquete cifrado')]
    ].map(([sym,title,text])=>`<div class="detail">${icon(sym,22)}<div><b>${title}</b><p>${text}</p></div></div>`).join('')}
    <small>${t('You described your work setting as','Entorno declarado')}: ${d.places[state.place]}</small></div>`
}
function work(d){
  const idx=Math.floor(state.elapsed/2)
  return `<div class="running"><div class="row spread"><b>${d.labels[idx]}</b><span class="row">${icon('clock')}${timeString(state.elapsed)}</span></div>
    <progress value="${idx}" max="6" aria-label="${t('Completed sections','Secciones completadas')}"></progress>
    ${d.labels.map((label,i)=>`<div class="row workline ${i===idx?'now':''}">${i<idx?icon('check'):i===idx?'<i class="spinner"></i>':icon('clock')} ${label}<small>${i<idx?(i===2&&!state.admin?t('Limited','Limitada'):t('Done','Lista')):i===idx?t('In progress','En curso'):t('Waiting','En espera')}</small></div>`).join('')}
    <details id="technical" ${state.technical?'open':''}><summary>${t('Activity log','Actividad')}</summary>
      <small>${t('Simulated · no actual activity','Simulación · sin actividad real')}<br>${d.labels.slice(0,idx+1).map((s,i)=>`${timeString(2*i)} · ${s}`).join('<br>')}<br>${d.network} · ${state.admin?t('Elevated','Elevado'):t('Standard user','Usuario estándar')}</small></details>
  </div>`
}
function result(d){
  return `<div class="stack"><div class="pill ${!state.net||!state.admin?'warn':''}">${!state.net||!state.admin?t('Completed with gaps','Completado con áreas pendientes'):t('Completed','Completado')}</div><p>${!state.admin?t('Administrator checks were skipped. ','Se omitieron las comprobaciones de administrador. '):''}${!state.net?t('Local Only. No network tests ran. ','Solo local. No se realizaron pruebas de red. '):!state.admin?t('SYSTEM access was not checked. ','No se comprobó el acceso de SYSTEM. '):''}${t('Cloud assignments could not be verified from this PC.','No se pudieron verificar las asignaciones en la nube desde este equipo.')}</p>
    <div class="detail">${icon('lock',23)}<div><b>Assessment.winpcinfo</b><p>${d.folders[state.folder]} · ${d.recipient}<br>${languages[+(state.language==='es')]} · HTML + JSON</p></div></div>
    <small>${t('Simulated package only. No files were saved or sent.','Solo paquete simulado. Sin guardar ni enviar archivos.')}</small>
    ${state.opened?`<small>${t('Viewing closed. The simulated temporary copy was removed.','Vista cerrada. Se eliminó la copia temporal simulada.')}</small>`:''}
    ${state.exported?`<small role="status">${t('Sample HTML download requested.','Descarga de HTML ficticio solicitada.')}</small>`:''}
    </div>`
}
