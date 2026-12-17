/* ---------- detail panel ---------- */
function find(id){for(var i=0;i<S.length;i++){if(cid(S[i])===id)return S[i];}return null;}
var PMAX=false,PW=0;
function panelClass(){return 'open'+(PMAX?' max':'');}
function syncGrip(){
  var p=$('panel'),g=$('grip'),show=p.className.indexOf('open')>=0&&!PMAX;
  g.style.display=show?'block':'none';
  if(show)g.style.right=(p.offsetWidth-4)+'px';
}
function applyPanel(){
  var p=$('panel');p.className=panelClass();
  p.style.width=(PMAX||!PW)?'':PW+'px';
  var b=p.querySelector('[data-max]');if(b)b.textContent=PMAX?'Restore size':'Full window';
  syncGrip();
}
function openPanel(id){
  var s=find(id);if(!s)return;
  try{history.replaceState(null,'','#s='+encodeURIComponent(id));}catch(e){}
  $('panel').innerHTML=detailHtml(s);applyPanel();$('panel').scrollTop=0;
}
function closePanel(){$('panel').className='';syncGrip();try{history.replaceState(null,'',location.pathname+location.search);}catch(e){}}
(function(){
  var g=$('grip'),drag=false;
  g.addEventListener('mousedown',function(e){drag=true;g.className='noprint drag';document.body.style.userSelect='none';e.preventDefault();});
  document.addEventListener('mousemove',function(e){
    if(!drag)return;
    PW=Math.max(420,Math.min(window.innerWidth,window.innerWidth-e.clientX));
    applyPanel();
  });
  document.addEventListener('mouseup',function(){if(drag){drag=false;g.className='noprint';document.body.style.userSelect='';}});
  g.addEventListener('dblclick',function(){PMAX=true;applyPanel();});
  window.addEventListener('resize',syncGrip);
})();
document.addEventListener('keydown',function(e){if(e.key==='Escape')closePanel();});
$('panel').addEventListener('click',function(e){
  if(e.target.getAttribute&&e.target.getAttribute('data-close'))closePanel();
  if(e.target.getAttribute&&e.target.getAttribute('data-max')){PMAX=!PMAX;applyPanel();}
  var op=e.target.getAttribute&&e.target.getAttribute('data-open');if(op)openPanel(op);
});
var RC=RVAR;
function impactList(o){var h='<ul>';o.items.forEach(function(i){h+='<li>'+evChip(i.evidence)+esc(i.text)+'</li>';});return h+'</ul>';}
function detailHtml(s){
  var es=s.external_secret,st=es&&es.store;
  var h='<div class="ph"><h2>'+esc(s.cluster)+' / '+esc(s.namespace)+' / '+esc(s.name)+'</h2><button data-max="1">'+(PMAX?'Restore size':'Full window')+'</button><button data-close="1">Close (Esc)</button></div><div class="pb">';
  h+='<div class="risk-banner" style="background:'+RC[s.risk_level]+'"><b>Risk: '+esc(s.risk_level)+'</b> &middot; '+s.consumer_count+' consumer(s) &middot; usage: '+esc(s.usage_status)+(s.exists?'':' &middot; SECRET OBJECT MISSING')+'</div>';
  h+='<div class="sec-h">1. Secret metadata</div>'+kv([
    ['Cluster',esc(s.cluster)],['Namespace',esc(s.namespace)],['Name',esc(s.name)],['Type',esc(s.type)],['Category',esc(s.category)],
    ['Keys in secret',s.exists?esc(s.data_keys)+' <span class="mut small">(values are never read)</span>':'-'],
    ['Key names',s.exists?(function(){var ks=(s.data_key_names||[]).slice();((es&&es.remote_refs)||[]).forEach(function(r){if(r.secretKey&&r.secretKey!=='*'&&ks.indexOf(r.secretKey)<0)ks.push(r.secretKey);});
      return ks.length?ks.map(function(k){return '<code>'+esc(k)+'</code>';}).join(' '):'<span class="mut small">not collected (--secrets-source table)</span>';})():'-'],
    ['Immutable',s.immutable?'yes':'no'],['Created',date(s.creationTimestamp)],
    ['Last updated',date(s.last_updated)+' <span class="mut small">(source: '+esc(s.last_updated_source)+')</span>'],
    ['Managed by',esc(s.managed_by||'-')],['Certificate',s.certificate?esc(s.certificate.name)+' (issuer '+esc(s.certificate.issuer_kind+'/'+s.certificate.issuer)+', ready '+esc(s.certificate.ready)+')':'-'],
    ['CSI SecretProviderClass',esc((s.csi_spcs||[]).join(', ')||'-')],
    ['Name appears in ConfigMaps',esc((s.configmap_mentions||[]).join(', ')||'-')+(s.configmap_mentions&&s.configmap_mentions.length?' <span class="ev ev-inferred">inferred</span>':'')]]);
  h+='<div class="sec-h">2. ExternalSecret mapping</div>';
  if(es){
    h+=kv([['ExternalSecret',esc(es.kind+' '+(es.namespace?es.namespace+'/':'')+es.name)],['Sync status',syncChip(s.sync_status)+(es.ready_reason?' '+esc(es.ready_reason):'')],
      ['Message',esc(es.ready_message||'-')],['Refresh interval',esc(es.refresh_interval)],['Last refresh',date(es.refresh_time)],
      ['Creation / deletion policy',esc(es.creation_policy+' / '+es.deletion_policy)],
      ['Remote key references',esc((es.remote_refs||[]).map(function(r){return (r.secretKey?r.secretKey+' <- ':'')+r.key+(r.property?'#'+r.property:'')+(r.version?'@'+r.version:'');}).join('\n')||'-').replace(/\n/g,'<br>')+' <span class="mut small">(references only, no values)</span>']]);
    if(s.externalsecret_conflict&&s.externalsecret_conflict.length)h+='<div class="warn" style="margin-top:8px">Multiple ExternalSecrets target this secret: '+esc(s.externalsecret_conflict.join(', '))+'</div>';
  }else h+='<div class="mut">Not managed by an ExternalSecret (none targets this secret).</div>';
  h+='<div class="sec-h">3. SecretStore information</div>';
  if(es){
    if(st&&!st.missing)h+=kv([['Store',esc(st.kind+' '+(st.namespace?st.namespace+'/':'')+st.name)],['Provider',esc(st.provider)],['Provider reference',esc(st.provider_ref||'-')],
      ['Ready',syncChip(st.ready==='True'?'Synced':st.ready==='False'?'Error':'Unknown').replace('Synced','Ready').replace('Error','Not ready')+(st.ready_reason?' '+esc(st.ready_reason):'')],['Message',esc(st.ready_message||'-')],
      ['Auth secrets',esc((st.auth_secrets||[]).map(function(a){return (a.namespace?a.namespace+'/':'')+a.name;}).join(', ')||'-')]]);
    else h+='<div class="warn">The referenced '+esc(es.store_kind)+' &lsquo;'+esc(es.store_name)+'&rsquo; was not found in the scanned scope.</div>';
  }else h+='<div class="mut">n/a</div>';
  h+='<div class="sec-h">4. Dependent workloads &amp; resources ('+s.consumer_count+') and 5. consumption method</div>';
  if(s.consumers.length){
    h+='<div class="tw" style="max-height:none"><table><tr><th class="nosort">Kind</th><th class="nosort">Namespace / Name</th><th class="nosort">Running?</th><th class="nosort">Container</th><th class="nosort">Consumed as</th><th class="nosort">Key / env var / mount</th><th class="nosort">Evidence</th></tr>';
    s.consumers.forEach(function(c){
      c.refs.forEach(function(r,i){
        h+='<tr>'+(i===0?'<td rowspan="'+c.refs.length+'">'+esc(c.kind)+'</td><td rowspan="'+c.refs.length+'">'+esc(c.namespace)+'/<b>'+esc(c.name)+'</b>'+(c.application?'<div class="small mut">app: '+esc(c.application)+'</div>':'')+(c.managed_by.length?'<div class="small mut">'+esc(c.managed_by.join(', '))+'</div>':'')+'</td><td rowspan="'+c.refs.length+'">'+stateTxt(c)+'</td>':'')
         +'<td class="small">'+esc(r.container?r.container+' ('+r.container_type.replace('_','-')+')':'(pod level)')+'</td><td>'+esc(r.method_label)+(r.optional?' <span class="small mut">optional</span>':'')+'</td>'
         +'<td class="mono">'+esc([r.env_name&&'env '+r.env_name,r.key&&'key '+r.key,r.mount_path&&'mount '+r.mount_path+(r.sub_path?' (subPath)':'')].filter(Boolean).join(' | ')||'-')+'</td>'
         +'<td>'+evChip(r.confidence)+'<span class="small mut">'+esc(r.directness)+(r.via?' via '+esc(r.via):'')+'</span></td></tr>';
      });
    });
    h+='</table></div>';
  }else h+='<div class="mut">No consumers discovered in the scanned resources. Application-level or out-of-cluster use cannot be ruled out.</div>';
  h+='<div class="sec-h">6. Dependency tree &amp; graph</div>'+treeHtml(s)+graphSvg(s);
  h+='<div class="sec-h">7. Potential impact of deletion</div><div class="imp">'+impactList(s.impact.deletion)+'</div>';
  h+='<div class="sec-h">8. Potential impact of rotation</div><div class="imp">'+impactList(s.impact.rotation)+'</div>';
  h+='<div class="sec-h">Potential impact of update</div><div class="imp">'+impactList(s.impact.update)+'</div>';
  h+='<div class="sec-h">9. Recommended operational action</div><div class="panelbox" style="margin:0"><b>'+esc(s.recommended_action)+'</b></div><div class="imp"><ul>';
  s.recommendations.forEach(function(r){h+='<li>'+evChip(r.evidence)+esc(r.text)+'</li>';});
  h+='</ul></div>';
  h+='<div class="sec-h">10. Risk classification &amp; reason</div><div>'+riskChip(s.risk_level)+' <span class="small mut">rules: '+esc((s.risk_rules||[]).join(', ')||'-')+'</span></div><div class="imp"><ul>';
  s.risk_reasons.forEach(function(r){h+='<li>'+evChip(r.evidence)+'<b>'+esc(r.rule)+'</b> ('+esc(r.level)+'): '+esc(r.text)+'</li>';});
  h+='</ul></div><div class="small mut">Usage: '+esc(s.usage_note)+'</div>';
  return h+'</div>';
}

