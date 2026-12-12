function reportBody(config,variant){
  const {native,admin,net,language}=config
  const {t,rows,names,status,pc,os,join,steps,placeText}=assessment(config)
  const isES=language==='es'
  const heading=native?t('Keep the Entra join. Check recovery.','Conservar la unión a Entra y verificar la recuperación.'):t('Test remote access before a wipe','Probar el acceso remoto antes del borrado')
  const lead=native?t('The local Desktop path leaves a backup question open. Confirm recovery and security reporting before widening access policies.','La ruta local del Escritorio no confirma la copia de seguridad. Verificar la recuperación y la telemetría antes de ampliar las directivas.'):t('A mapped Finance drive and a certificate-based VPN may need to be restored together. Prove the connection on a native Entra pilot first.','La unidad de Finanzas y la VPN con certificado podrían necesitar una restauración conjunta. Verificar la conexión en un piloto nativo de Entra.')
  const skip=!admin||!net
  const details=t('Impact, owner & verification','Impacto, responsable y verificación')
  const findings=rows.map(r=>`<article id="finding${r.area}-${r.id}" class="reviewitem" data-idx="${r.area}" data-kind="${r.kind}" data-ref="${r.id}">
      <div class="row spread"><span class="pill ${['','warn','bad','warn','',''][r.kind]}">${status[r.kind]}</span><span class="num">${r.id} · ${names[r.area]}</span></div>
      <h2>${r.title}</h2>
      <p>${r.observed}</p>
      <details open><summary>${details}</summary>
        <p><b>${t('Impact','Impacto')}</b>${r.impact}</p>
        <p><b>${r.owner} · ${t('Next check','Próxima verificación')}</b>${r.check}</p>
        <p><a href="#${r.id}" data-proof="${r.id}">${r.id} · ${r.source} · ${r.context}</a></p>
      </details>
    </article>`).join('')
  const evidence=`<section class="rbox" id="evidence" tabindex="-1"><h2>${t('Technical evidence','Evidencia técnica')}</h2>
    <small>${t('Synthetic record v2 · 10:42 local time. Only the sample session is represented.','Registro ficticio v2 · 10:42, hora local. Solo se representa la sesión de ejemplo.')}</small>
    <table><thead><tr>${['ID',t('Source','Origen'),t('Context','Contexto'),t('Observation','Observación')].map(c=>`<th>${c}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(r=>`<tr id="${r.id}" tabindex="-1" data-eref="${r.id}"><td><a href="#finding${r.area}-${r.id}" data-return="${r.id}">${r.id}</a></td><td>${r.source}</td><td>${r.context}</td><td>${r.observed}</td></tr>`).join('')}</tbody></table></section>`
  const plan=`<section id="plan" class="rbox" tabindex="-1"><div class="eyebrow">${t('Migration plan','Plan de migración')}</div>
    <h2>${t('Sequence the Zero Trust pilot','Secuencia del piloto Zero Trust')}</h2>
    <ol>${steps.map(s=>`<li>${s}</li>`).join('')}</ol></section>`
  const title=t('Assessment report','Informe de evaluación')
  const nav=names.map((n,i)=>`<a href="#${i===0?'overview':i===9?'plan':i===10?'evidence':'finding'+i+'-'+rows.find(r=>r.area===i).id}" data-area="${i}" ${!i?'aria-current="true"':''}><span>${String(i+1).padStart(2,'0')}</span>${n}</a>`).join('')
  return `<div class="report r${variant}" lang="${language}">
    <div class="rbar row spread"><div class="row">${brand}<span class="pill">${t('Synthetic data','Datos ficticios')}</span></div>
      <div class="row noPrint" id="rcontrols" hidden>
        <button data-print="summary">${icon('print')}${t('Print summary','Imprimir resumen')}</button>
        <button data-print="all" class="flat">${t('Print all','Imprimir todo')}</button>
        <span id="inapp" class="row"></span>
      </div>
    </div>
    <div class="rinner">
      <nav class="rail" aria-label="${title}">${nav}</nav>
      <div class="rbody">
        <section id="overview" class="head" tabindex="-1">
          <div class="eyebrow">${title} · ${skip?t('Completed with gaps','Con áreas pendientes'):t('Completed','Completado')} · ${t('Fictional case','Caso ficticio')}</div>
          <h1>${heading}</h1><p>${lead}</p>
          <div class="summary"><b>${pc}</b><span>${os}</span><span>${join}</span></div>
          <small>${t('Operator context','Contexto declarado')}: ${placeText} · ${net?t('Connectivity enabled','Conectividad habilitada'):t('Local Only · no network tests','Solo local · sin pruebas de red')} · ${admin?t('Elevated checks allowed','Acceso elevado permitido'):t('Elevation declined','Acceso elevado denegado')}</small>
          <small>${t('One device. Tenant assignments and actual cloud reporting remain unverified.','Un equipo. Asignaciones y telemetría en la nube sin verificar.')} ${skip?t('Skipped checks are listed below.','Se indican las pruebas omitidas.') : ''}</small>
        </section>
        ${variant==='C'?plan:''}
        <div id="rtools" hidden>
          <div class="rtools row">
            <input type="search" id="rsearch" aria-label="${t('Search findings','Buscar hallazgos')}" placeholder="${t('Search findings, owners, evidence…','Buscar hallazgos, responsables, evidencia…')}">
            <select aria-label="${t('Filter by status','Filtrar por estado')}" id="rfilter">${opts([t('All statuses','Todos los estados'),...status],0)}</select>
            <select aria-label="${t('Sort findings','Ordenar hallazgos')}" id="rsort">${opts([t('Review order','Orden de revisión'),t('Blockers first','Bloqueos primero'),t('By section','Por sección')],0)}</select>
          </div>
          <div class="row spread rnavtools">
            <span class="resultcount" id="rcount" aria-live="polite"></span>
            <div class="row"><button class="flat compact" id="rclear">${t('Clear filters','Quitar filtros')}</button>
            <button class="compact" id="rexpand" data-open="${t('Expand all','Expandir todo')}" data-close="${t('Collapse all','Contraer todo')}">${t('Expand all','Expandir todo')}</button></div>
          </div>
        </div>
        <div class="reviewlist" id="rlist">${findings}</div>
        ${variant==='C'?'':plan}
        ${evidence}
        <footer class="sources" id="sources">
          <strong>${t('Microsoft Learn · reviewed 12 Dec 2026','Microsoft Learn · revisión del 12 dic 2026')}</strong>
          <small>${t('Optional links open online. This offline report does not contact Microsoft.','Los enlaces opcionales abren páginas en línea. Este informe sin conexión no contacta con Microsoft.')}</small>
          <a target="_blank" rel="noreferrer" href="https://learn.microsoft.com/intune/solutions/cloud-native-endpoints/entra-join-types">${t('Plan Microsoft Entra join','Planificar la unión a Microsoft Entra')} ↗</a>
          <a target="_blank" rel="noreferrer" href="https://learn.microsoft.com/en-us/windows/deployment/windows-autopilot/windows-autopilot-reset">${t('Windows Autopilot Reset limitations','Limitaciones de Windows Autopilot Reset')} ↗</a>
          <small>WIN-PCInfo · ${t('Fictional sample only. No PC was assessed.','Solo datos ficticios. No se evaluó ningún equipo.')}</small>
        </footer>
      </div>
    </div>
  </div>`
}

// Export contains only rendered sample content, its styles and this offline enhancement.
function wireReport(){
  const q=id=>document.getElementById(id)
  const list=q('rlist'),items=Array.from(list.children),report=list.closest('.report')
  const nav=Array.from(report.querySelectorAll('[data-area]'))
  const es=report.lang==='es',search=q('rsearch'),filter=q('rfilter'),sort=q('rsort'),expand=q('rexpand')
  const text=s=>s.normalize('NFD').replace(/\p{Diacritic}/gu,'').toLowerCase()
  // Script-free copies include the impact, action and owner in every printed finding.
  if(!report.classList.contains('rC'))for(const row of items){
    row.querySelector('details').open=report.classList.contains('rA')&&row.dataset.ref==='E01'
  }
  let area=0
  q('rtools').hidden=q('rcontrols').hidden=false
  function update(){
    const needle=text(search.value.trim())
    nav.forEach(a=>{if(+a.dataset.area===area)a.setAttribute('aria-current','true');else a.removeAttribute('aria-current')})
    let count=0
    for(const row of items){
      row.hidden=(area>0&&area<9&&+row.dataset.idx!==area)||(filter.value>0&&+row.dataset.kind!==filter.value-1)||!text(row.textContent).includes(needle)
      q(row.dataset.ref).hidden=row.hidden
      if(!row.hidden)count++
    }
    const title=nav[area].lastChild.textContent
    q('rcount').textContent=title+' · '+count+' '+(es?'de ':'of ')+items.length+(es?' hallazgos':' findings')
    const priority=[4,1,0,2,3,5]
    const rank=r=>sort.value==='1'?priority[r.dataset.kind]:sort.value==='2'?+r.dataset.idx:items.indexOf(r)
    for(const row of items.slice().sort((a,b)=>rank(a)-rank(b)))list.append(row)
    expand.textContent=count&&items.filter(i=>!i.hidden).every(i=>i.querySelector('details').open)?expand.dataset.close:expand.dataset.open
  }
  function clear(n=0){area=n;search.value='';filter.value='0';update()}
  function jump(el){el.tabIndex=-1;el.focus({preventScroll:true});el.scrollIntoView({block:el.matches('tr')?'center':'start'})}
  search.oninput=filter.onchange=sort.onchange=update
  q('rclear').onclick=()=>{clear();search.focus()}
  expand.onclick=()=>{const allow=expand.textContent===expand.dataset.open;for(const item of items)if(!item.hidden)item.querySelector('details').open=allow;update()}
  for(const row of items)row.querySelector('details').ontoggle=()=>{
    expand.textContent=items.some(r=>!r.hidden&&!r.querySelector('details').open)?expand.dataset.open:expand.dataset.close
  }
  for(const a of nav)a.onclick=e=>{
    e.preventDefault();clear(+a.dataset.area)
    if(!area){(report.closest('.screen')||window).scrollTo(0,0);q('overview').focus({preventScroll:true})}
    else if(area>=9)jump(area===9?q('plan'):q('evidence'))
    else {jump(q('rtools'));const r=items.find(i=>!i.hidden);r.querySelector('details').open=true}
  }
  for(const a of report.querySelectorAll('[data-proof],[data-return]'))a.onclick=e=>{
    e.preventDefault()
    const to=q(a.hash.slice(1))
    if(a.dataset.return)to.querySelector('details').open=true
    jump(to)
  }
  for(const b of report.querySelectorAll('[data-print]'))b.onclick=()=>{
    const state=items.map(r=>[r.hidden,r.querySelector('details').open])
    report.classList.toggle('summaryPrint',b.dataset.print==='summary')
    for(const item of items){item.hidden=q(item.dataset.ref).hidden=false;item.querySelector('details').open=true}
    const reset=()=>{report.classList.remove('summaryPrint');items.forEach((r,i)=>{r.hidden=q(r.dataset.ref).hidden=state[i][0];r.querySelector('details').open=state[i][1]})}
    window.addEventListener('afterprint',reset,{once:true})
    window.print()
  }
  update()
}
