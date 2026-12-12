function welcome(d){
  const a=[
    ['layers',t('Review the scope','Revisa el alcance'),t('Choose how to check this device.','Elige cómo evaluar este equipo.')],
    ['shield',t('Stay in control','Tú decides'),t('Approve once or stop at any time.','Aprueba una vez o detén la evaluación.')],
    ['lock',t('Keep results private','Resultados privados'),t('Open the report or share it privately.','Abre o comparte el informe en privado.')]
  ]
  if(variant==='B')return `<div class="inventory">${d.labels.slice(0,5).map((n,i)=>`<div class="row">${icon(['pc','user','shield','layers','net'][i])}${n}<small>${t('Included','Incluido')}</small></div>`).join('')}</div>`
  if(variant==='C')return `<div class="caseFacts"><div>${icon('pc')} ${d.device} · ${d.os}</div><div>${icon('shield')} ${t('Read only · nothing sent automatically','Solo lectura · sin envío automático')}</div></div>`
  return `<div class="benefits">${a.map(([id,n,l])=>`<div class="detail"><span>${icon(id,21)}</span><div><b>${n}</b><p>${l}</p></div></div>`).join('')}</div>`
}
function actions(){
  const i=state.stage
  const next=button('continue',t('Continue','Continuar')+' '+icon('arrow'),'primary')
  const back=button('back',t('Back','Atrás'),'flat','back')
  return `<div class="actions row">${[
    button('continue',t('Get started','Comenzar')+' '+icon('arrow'),'primary'),
    back+next,
    back+button('decline',t('Decline','Rechazar'))+button('approve',t('Approve & start','Aprobar e iniciar'),'primary','play'),
    button('cancel',t('Cancel assessment','Cancelar evaluación')),
    button('open',state.opened?t('Reopen report','Volver a abrir'):t('Open report','Abrir informe'),'primary','file')+button('share',t('Sharing','Compartir'),'','lock')+button('export',t('Save HTML','Guardar HTML'),'flat','out'),
    button('reset',t('Load verified example','Cargar ejemplo verificado'),'primary','shield'),
    button('reset',t('Start again','Empezar de nuevo'),'primary','redo'),
    button('edit',t('Review options','Revisar opciones'),'primary','options')
  ][i]}</div>`
}
function panel(d){
  const i=state.stage
  const intro=[
    t('See what’s on this PC and create a private report for your IT team. Nothing on your device will change.','Conoce tu equipo y crea un informe privado para TI. No se modificará el dispositivo.'),
    t('All local categories are included. You can review the plan before anything starts.','Se incluyen todas las categorías locales. Revisa el plan antes de iniciar.'),
    t('Check what you’re allowing. No assessment has started.','Comprueba qué autorizas. La evaluación aún no ha empezado.'),
    t('Simulating six stages. Nothing is being collected.','Simulación de seis etapas. No se recopilan datos.'),
    '',
    t('No assessment started. Close this copy and ask the person who sent it for the signed application.','La evaluación no comenzó. Cierra esta copia y solicita la aplicación firmada a quien te la envió.'),
    t('All simulated checks stopped. Temporary work was cleared. No report was saved.','Se detuvieron las pruebas simuladas y se eliminaron los datos temporales. No se guardó ningún informe.'),
    t('No checks ran. No report was created.','No se realizaron pruebas ni se creó ningún informe.')
  ]
  let title=d.stages[i]
  if(!i)title=variant==='A'?t('Let’s check your PC','Vamos a evaluar tu equipo'):variant==='B'?t('Assessment overview','Resumen de la evaluación'):t('Ready to begin?','¿Empezamos?')
  const heading=`<h1 tabindex="-1" id="headline">${title}</h1>`
  const body=[welcome,options,review,work,result][i]?.(d)||`<div class="notice">${icon(i===5?'warn':'info',22)} ${t('No results available','Sin resultados disponibles')}</div>`
  const titleTag=i<=4?d.steps[i]:t('Stopped','Detenido')
  return `<section class="panel">
    <div class="eyebrow">${variant==='A'?`${i<=4?'0'+(i+1)+' / 05 · ':''}${titleTag}`:variant==='B'?t('Comprehensive assessment','Evaluación completa'):t('WIN-PCInfo assistant','Asistente WIN-PCInfo')}</div>
    ${heading}${intro[i]?`<p class="lead">${intro[i]}</p>`:''}
    ${body}${actions()}
  </section>`
}
function VariantA(d){
  return `<div class="guide">
    <aside class="intro">
      <div class="row">${icon('shield')}${t('Private assessment','Evaluación privada')}</div>
      ${glass()}
      <div><h2>${d.device}</h2><p>${d.os}</p></div>
      <div class="track">${d.steps.map((s,i)=>`<span title="${s}" class="${i<=Math.min(state.stage,4)&&state.stage<=4?'filled':''}"></span>`).join('')}</div>
    </aside>
    ${panel(d)}</div>`
}
function VariantB(d){
  const n=state.stage
  return `<div class="console"><aside class="sidenav">
    <div class="device">${icon('pc',38)}<div><b>${d.device}</b><small>${d.os}</small></div></div>
    <ol>${d.steps.map((label,i)=>`<li class="${n===i?'active':''}">${icon(n>i&&n<5?'check':['desk','options','shield','clock','file'][i])}${label}</li>`).join('')}</ol>
    <div class="consolefoot"><small>${t('Session','Sesión')}</small><strong>${n===5?t('Verification failed','Verificación fallida'):n>4?t('Stopped','Detenida'):d.steps[n]}</strong></div>
  </aside>
  ${panel(d)}
  <aside class="session">
    <h3>${t('Session details','Datos de sesión')}</h3>
    ${[[t('Connection','Conexión'),d.network],[t('Access','Acceso'),n===4||n===3?state.admin?t('Administrator','Administrador'):t('Standard user','Usuario estándar'):t('Not requested','Sin solicitar')],[t('Report language','Idioma del informe'),languages[+(state.language==='es')]],[t('Can open results','Acceso a resultados'),d.recipient]].map(([h,v])=>`<div><small>${h}</small><b>${v}</b></div>`).join('')}
    ${n===0||n===2?button('edit',t('Change options','Editar opciones'),'compact','options'):''}
  </aside></div>`
}
function VariantC(d){
  const i=state.stage
  const previous=[t('Selected this PC','Equipo seleccionado'),d.network+' · '+d.recipient,t('Plan approved','Plan aprobado'),t('Assessment finished','Evaluación finalizada')]
  return `<div class="chrono">
    <div class="row spread"><span class="eyebrow">${t('Private session','Sesión privada')}</span><small>${i===5?t('Verification failed','Error de verificación'):d.device+' · '+d.os}</small></div>
    <div class="thread">
      ${d.steps.slice(0,i<=4?i:i===6?3:i===7?2:0).map((s,k)=>`<div class="past"><span>${icon('check',16)}</span><div><small>${s}</small><b>${previous[k]}</b></div>${i===2&&k===1?button('edit',t('Edit','Editar'),'flat compact'):''}</div>`).join('')}
      <div class="current"><span class="mark">${icon(i===5?'warn':'pc',22)}</span>${panel(d)}</div>
    </div></div>`
}
function modal(d){
  const action=state.dialog
  if(!action)return ''
  const [title,text,buttons]={
    rights:[t('Allow administrator checks?','¿Permitir pruebas de administrador?'),t('This is a simulated permission request. Declining skips protected security checks and any SYSTEM service tests.','Esta solicitud es simulada. Si la rechazas, se omiten pruebas protegidas de seguridad y servicios de SYSTEM.'),button('standard',t('Continue without admin','Continuar sin permisos'))+button('admin',t('Allow','Permitir'),'primary')],
    cancel:[t('Stop the assessment?','¿Detener la evaluación?'),t('This simulation will discard incomplete results and clear temporary data.','Esta simulación descartará resultados incompletos y borrará datos temporales.'),button('resume',t('Keep running','Continuar'))+button('stop',t('Stop and discard','Detener y descartar'),'primary')],
    share:[t('Private sharing','Entrega privada'),state.recipient?t('The example encrypted package is available to you and the verified IT consultant. Use an approved private channel. No transfer takes place here.','Tú y el consultor verificado pueden abrir el paquete cifrado de ejemplo. Usa un canal privado autorizado. No se realiza ninguna transferencia.'):t('Only your Windows account can open this example package. To include a consultant, restart and select their verified profile before approval.','Solo tu cuenta puede abrir el ejemplo. Para incluir a un consultor, reinicia y selecciona su perfil antes de aprobar.'),button('resume',t('Done','Listo'),'primary')],
    export:[t('Save an unencrypted report?','¿Guardar un informe sin cifrar?'),t('Anyone with the HTML file can read it. Choose a private folder when saving, share only through an approved channel and delete it after use. This download contains fictional data only.','Cualquiera con el HTML puede leerlo. Elige una carpeta privada al guardar, compártelo solo por un canal autorizado y elimínalo al terminar. La descarga contiene solo datos ficticios.'),button('resume',t('Cancel','Cancelar'))+button('download',t('Download sample','Descargar ejemplo'),'primary','out')]
  }[action]
  return `<dialog id="prompt" aria-labelledby="modalTitle"><div class="stack"><span class="eyebrow">${t('Simulation','Simulación')}</span><h2 id="modalTitle">${title}</h2><p>${text}</p><div class="row">${buttons}</div></div></dialog>`
}

function switchVariant(delta){
  const target='ABC'[('ABC'.indexOf(variant)+delta+3)%3]
  const url=new URL(location.href)
  url.searchParams.set('variant',target)
  // Some local file origins cannot replace a query string. Keep state and use a fragment instead.
  try { history.replaceState(null,'',url);variant=target;draw(true) }
  catch {variant=target;location.hash='variant='+variant;draw(true)}
}
function reportConfig(){
  return state.preview?{native:state.native,place:state.native?2:4,admin:true,net:true,language:state.language}:state
}
function save(){
  const html=`<!doctype html><html lang="${state.language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <title>WIN-PCInfo · ${languages[+(state.language==='es')]} · DEMO</title>
    <style>${$('reportStyle').textContent}</style></head>
    <body><main>${reportBody(state,variant)}</main><script>(${wireReport.toString()})();<\/script></body></html>`
  const url=URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}))
  const a=document.createElement('a')
  a.href=url;a.download=`WIN-PCInfo-DEMO-${variant}-${state.language}.html`;a.click()
  setTimeout(()=>URL.revokeObjectURL(url),30000)
  state.exported=true
}
function draw(reset=false,focusId=''){
  t=words(lang)
  const d=wordsForRun(),root=$('root')
  document.documentElement.lang=state.report?reportConfig().language:lang
  document.title='WIN-PCInfo · '+reports['ABC'.indexOf(variant)]+' · '+(state.report?t('Report','Informe'):d.stages[state.stage])
  document.body.className='v'+variant+(state.report?' reading':'')
  const top=root.querySelector?.(".screen")?.scrollTop||0
  if(state.report){
    const c=reportConfig(),r=words(c.language)
    root.innerHTML='<div class="screen">'+reportBody(c,variant)+'</div>'+scenarioBar()
    $('inapp').innerHTML=select('reportlang',languages,+(c.language==='es'),r('Report language','Idioma del informe'),'compact')+
      button('backToApp',r('Close report','Cerrar informe'),'primary','close')
    wireReport()
  }else{
    root.innerHTML=`<div class="screen"><div class="frame">${header()}${({A:VariantA,B:VariantB,C:VariantC})[variant](d)}
      <footer class="fineprint">${icon('info',15)} ${t('Interactive prototype. No device scan, system changes or network tests.','Prototipo interactivo. Sin análisis del dispositivo, cambios ni pruebas de red.')}</footer></div></div>${scenarioBar()}${modal(d)}`
    if(state.dialog){
      $('prompt').showModal()
      $('prompt').oncancel=e=>{e.preventDefault();act('resume')}
    }
    if($('technical'))$('technical').ontoggle=e=>{state.technical=e.target.open}
  }
  root.querySelector?.(".screen")?.scrollTo(0,reset?0:top)
  if(reset){
    if(!state.dialog)($(state.report?'overview':'headline'))?.focus({preventScroll:true})
  }
  if(focusId)$(focusId)?.focus({preventScroll:true})
}
function act(a){
  const last=state.dialog
  state.dialog=''
  switch(a){
    case 'prev':return switchVariant(-1)
    case 'next':return switchVariant(1)
    case 'reset':fresh(state.native);break
    case 'sample':state.preview=state.report=true;break
    case 'open':state.report=true;state.preview=false;break
    case 'backToApp':if(!state.preview)state.opened=true;state.report=state.preview=false;break
    case 'edit':state.stage=1;break
    case 'back':state.stage--;break
    case 'continue':state.stage++;break
    case 'decline':state.stage=7;break
    case 'approve':state.dialog='rights';break
    case 'standard':case 'admin':state.stage=3;state.admin=a==='admin';clock=Date.now();break
    case 'stop':state.stage=6;break
    case 'cancel':case 'share':case 'export':state.dialog=a;break
    case 'resume':if(last==='cancel')clock=Date.now()-state.elapsed*1000;break
    case 'download':save();break
    default:return
  }
  draw(!state.dialog)
  if(last&&a==='resume')document.querySelector(`[data-act="${last==='rights'?'approve':last}"]`)?.focus()
}
document.addEventListener('click',e=>{
  const btn=e.target.closest('[data-act]')
  if(btn)act(btn.dataset.act)
})
document.addEventListener('change',e=>{
  const f=e.target,k=f.id,i=+f.value
  switch(k){
    case 'case':fresh(i===1);if(i===2)state.stage=5;break
    case 'uilang':lang=i?'es':'en';break
    case 'rlang':state.language=i?'es':'en';break
    case 'reportlang':state.language=i?'es':'en';break
    case 'net':state.net=f.checked;break
    case 'place':case 'folder':state[k]=i;break
    case 'recipient':state.recipient=!!i;break
    default:return
  }
  draw(k==='case',k==='case'?'':k)
})
document.addEventListener('keydown',e=>{
  if(e.altKey||e.ctrlKey||e.metaKey||state.dialog||e.target.closest('input,select,textarea,[contenteditable]'))return
  if(e.key==='ArrowRight'||e.key==='ArrowLeft'){e.preventDefault();switchVariant(e.key==='ArrowRight'?1:-1)}
  if(e.key==='Escape'&&state.report)act('backToApp')
})
setInterval(()=>{
  if(state.stage!==3||state.dialog||state.report)return
  const elapsed=Math.min(12,Math.floor((Date.now()-clock)/1000))
  if(elapsed===state.elapsed)return
  state.elapsed=elapsed
  if(elapsed===12){state.stage=4;draw(true);return}
  const current=document.querySelector('.running')
  const focused=current.contains(document.activeElement)
  current.outerHTML=work(wordsForRun())
  $('technical').ontoggle=e=>{state.technical=e.target.open}
  if(focused)$('technical').querySelector('summary').focus({preventScroll:true})
},250)
draw()
