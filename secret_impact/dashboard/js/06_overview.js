/* ---------- overview ---------- */
var AN=null;
function statusChip(v){return '<span class="chip '+(v==='complete'?'c-ok':v==='partial'?'c-warn':'c-bad')+'">'+esc(v)+'</span>';}
function posture(A){
  if(D.interrupted||SUM.clusters_failed||SUM.clusters_interrupted)return {c:'bad',t:'Incomplete scan'};
  if(SUM.clusters_partial||SUM.api_errors||(D.problems&&D.problems.length))return {c:'warn',t:'Partial coverage'};
  return {c:'ok',t:'Complete coverage'};
}
function execSummary(A){
  var real=A.real.length,r=A.risk,p=posture(A),L=[];
  var head;
  if(!real)head='No Kubernetes Secrets were discovered in the scanned scope.';
  else if(r.Critical||r.High)head=plural(r.Critical+r.High,'secret')+' ('+plural(r.Critical,'Critical','Critical')+', '+num(r.High)+' High) carry the widest operational impact of the '+num(real)+' scanned.';
  else head='None of the '+num(real)+' scanned secrets is rated Critical or High.';
  L.push('<b>Scope:</b> '+plural(real,'secret')+' in '+plural(SUM.namespaces,'namespace')+' across '+plural(SUM.clusters_scanned,'cluster')+' ('+num(SUM.clusters_total)+' configured); '+plural(SUM.dependent_workloads,'distinct workload')+' consume at least one of them. Scan took '+secs(A.wallSec)+'.');
  if(real)L.push('<b>Risk posture:</b> '+RISKS.map(function(k){return num(r[k])+' '+k;}).join(', ')+'. '+(r.Unknown?pct(r.Unknown,real,0)+' are Unknown, meaning impact cannot be determined from cluster state; they are not treated as safe.':''));
  if(real)L.push('<b>Usage:</b> '+num(A.usage.Used)+' used, '+num(A.usage.Unused)+' appear unused, '+num(A.usage.Unknown)+' undetermined. &ldquo;Unused&rdquo; only means no in-cluster consumer was found; it is not evidence a secret is safe to delete.');
  if(A.es||A.esGhost){var ok=A.sync.Synced||0;L.push('<b>External secret management:</b> '+num(SUM.externalsecrets)+' ExternalSecrets found. '+num(A.es)+' of the '+num(real)+' existing secrets ('+pct(A.es,real,0)+' of all secrets) are created by an ExternalSecret, and '+num(ok)+' of those are Synced'+(A.esGhost?'. '+plural(A.esGhost,'ExternalSecret')+' point to a target secret that does not exist yet':'')+'.');}
  if(SUM.missing_references)L.push('<b>Dangling references:</b> '+plural(SUM.missing_references,'consumer reference')+' point to secrets that do not exist.');
  if(p.c!=='ok')L.push('<b>Caveat:</b> coverage is incomplete ('+(D.interrupted?'scan interrupted; ':'')+num(SUM.clusters_failed)+' failed, '+num(SUM.clusters_partial)+' partial clusters, '+num(SUM.api_errors)+' API gaps). Figures are lower bounds for the affected resources.');
  return '<div class="hero"><div><h2>Executive summary</h2><div class="headline">'+esc(head)+'</div><ul>'+L.map(function(x){return '<li>'+x+'</li>';}).join('')+'</ul></div>'
   +'<div class="posture">'+(p.c==='ok'?'<div><span class="pill ok">'+icon('shield')+esc(p.t)+'</span></div>':'')
   +'<div class="gauge">'+ring(real-r.Unknown,real,'Secrets with a determinable risk level','var(--acc)')+'<div><b>Risk determinable</b><div class="gl">'+num(real-r.Unknown)+' of '+num(real)+' secrets not Unknown</div></div></div></div></div>';
}
function kpiCards(A){
  var real=A.real.length,r=A.risk;
  return [
   {i:'key',l:'Kubernetes secrets',v:num(SUM.secrets),s:'in '+plural(SUM.namespaces,'namespace'),f:{},k:'var(--acc)'},
   {i:'server',l:'Clusters scanned',v:SUM.clusters_scanned+' / '+SUM.clusters_total,s:SUM.clusters_partial+' partial, '+SUM.clusters_failed+' failed',f:{go:'scan'},k:SUM.clusters_failed?'var(--bad)':SUM.clusters_partial?'var(--med)':'var(--ok)'},
   {i:'box',l:'Dependent workloads',v:num(SUM.dependent_workloads),s:'distinct, consuming a secret',f:null,k:'var(--acc)'},
   {i:'refresh',l:'ExternalSecrets',v:num(SUM.externalsecrets),s:A.es?pct(A.sync.Synced||0,A.es,0)+' of managed secrets Synced':'none found',f:{sync:'any-es'},k:'var(--acc)'},
   {i:'db',l:'Secret stores',v:num(SUM.secretstores+SUM.clustersecretstores),s:num(SUM.secretstores)+' namespaced, '+num(SUM.clustersecretstores)+' cluster-wide',f:null,k:'var(--acc)'},
   {i:'flame',l:'Critical risk',v:num(r.Critical),s:pct(r.Critical,real)+' of secrets',f:{risk:'Critical'},k:'var(--crit)',b:real?r.Critical*100/real:0},
   {i:'alert',l:'High risk',v:num(r.High),s:pct(r.High,real)+' of secrets',f:{risk:'High'},k:'var(--high)',b:real?r.High*100/real:0},
   {i:'eyeoff',l:'Appear unused',v:num(SUM.unused_secrets),s:'not proof of safe-to-delete',f:{usage:'Unused'},k:'var(--med)',b:real?SUM.unused_secrets*100/real:0},
   {i:'help',l:'Usage undetermined',v:num(SUM.unknown_usage_secrets),s:pct(SUM.unknown_usage_secrets,real)+' of secrets',f:{usage:'Unknown'},k:'var(--unk)',b:real?SUM.unknown_usage_secrets*100/real:0},
   {i:'alert',l:'Unhealthy sync',v:num(SUM.unhealthy_sync),s:'ExternalSecret not Synced',f:{sync:'bad'},k:SUM.unhealthy_sync?'var(--bad)':'var(--ok)'},
   {i:'link',l:'Dangling references',v:num(SUM.missing_references),s:'consumers of missing secrets',f:{go:'scan'},k:SUM.missing_references?'var(--med)':'var(--ok)'},
   {i:'clock',l:'Scan duration',v:secs(A.wallSec),s:A.tel.withStats?num(A.tel.calls)+' API calls':'wall-clock time',f:null,k:'var(--acc)'}
  ];
}
function riskSegs(A){return RISKS.map(function(k){return {l:k,v:A.risk[k]||0,c:RVAR[k],f:{risk:k}};});}
function usageSegs(A){return [{l:'Used',v:A.usage.Used||0,c:'var(--ok)',f:{usage:'Used'}},{l:'Appear unused',v:A.usage.Unused||0,c:'var(--med)',f:{usage:'Unused'}},{l:'Undetermined',v:A.usage.Unknown||0,c:'var(--unk)',f:{usage:'Unknown'}}];}
function syncSegs(A){
  var col={Synced:'var(--ok)',Error:'var(--bad)','Missing secret':'var(--high)',Unknown:'var(--med)'};
  return ['Synced','Error','Missing secret','Unknown'].filter(function(k){return A.sync[k];}).map(function(k){return {l:k,v:A.sync[k],c:col[k],f:{sync:k}};});
}
function panel(w,title,sub,body,extra){return '<div class="panelbox g'+w+'"><div class="phd"><div><h2>'+esc(title)+'</h2>'+(sub?'<p class="sub">'+esc(sub)+'</p>':'')+'</div>'+(extra||'')+'</div>'+body+'</div>';}
function obsHtml(A){
  var O=observations(A),lab={crit:'Action',warn:'Attention',info:'Note',good:'OK'};
  var h='<ul class="obs">';
  O.forEach(function(o){
    var a=o.f?(o.f.go?' data-go="'+esc(o.f.go)+'"':fAttr(o.f)):'';
    h+='<li class="'+o.sev+'"><span class="sev '+o.sev+'">'+lab[o.sev]+'</span><div><div class="ot">'+esc(o.title)+'</div><div class="od">'+esc(o.detail)+(o.link?' <a'+a+' tabindex="0" role="button">'+esc(o.link)+' &rarr;</a>':'')+'</div></div></li>';
  });
  return h+'</ul>';
}
function renderOverview(){
  var A=AN=analytics(),real=A.real.length,r=A.risk,h=execSummary(A);
  var cards=kpiCards(A);
  h+='<div class="cards">';
  cards.forEach(function(c,i){
    h+='<div class="card'+(c.f?' click':'')+'" style="--kc:'+c.k+'"'+(c.f?' data-card="'+i+'" tabindex="0" role="button"':'')+'><div class="top"><span>'+esc(c.l)+'</span>'+icon(c.i)+'</div><div class="n">'+esc(c.v)+'</div><div class="s">'+esc(c.s)+'</div>'+(c.b!=null?'<div class="bar"><i style="width:'+Math.min(100,c.b).toFixed(1)+'%"></i></div>':'')+'</div>';
  });
  h+='</div>';
  h+='<div class="grid">';
  h+=panel(4,'Risk distribution','Documented rules, see Scan details. Click a level to filter.',donutBlock(riskSegs(A),num(real),'secrets',170));
  h+=panel(4,'Usage status','Consumers found in the scanned resources.',donutBlock(usageSegs(A),pct(A.usage.Used||0,real,0),'used',170));
  h+=panel(4,'ExternalSecret sync health',A.es?plural(A.es,'managed secret')+' (Ready condition)':'No ExternalSecrets found',A.es?donutBlock(syncSegs(A),pct(A.sync.Synced||0,A.es,0),'synced',170):'<div class="mut small">This cluster has no ExternalSecret-managed secrets in scope.</div>');
  h+='</div><div class="grid">';
  var tn=topNamespaces(A,10);
  h+=panel(6,'Namespaces with the most Critical / High secrets','Top '+tn.length+' by Critical, then High. Colours show the full risk mix of each namespace.',tn.length?hbars(tn.map(function(n){return {l:nsLabel(n.cluster,n.ns),v:n.n,f:{cluster:n.cluster,ns:n.ns},tip:nsLabel(n.cluster,n.ns)+': '+num(n.n)+' secrets ('+num(n.Critical)+' Critical, '+num(n.High)+' High)',segs:RISKS.map(function(k){return {l:k,v:n[k],c:RVAR[k]};})};})):'<div class="mut small">No Critical or High secrets.</div>');
  var ty=topCounts(A.types,10),tyAll=Object.keys(A.types).length;
  h+=panel(6,'Secret types',tyAll>ty.length?'Top '+ty.length+' of '+tyAll+' types.':plural(tyAll,'type'),hbars(ty.map(function(t){return {l:t[0],v:t[1],f:{type:t[0]},c:'var(--acc)'};})));
  h+='</div><div class="grid">';
  h+=panel(6,'Consumers per secret','Number of consuming resources found for each secret. Zero does not mean safe to delete.',vbars(BUCKETS.map(function(b){return {l:b,v:A.buckets[b],f:{consumers:b},tip:b+' consumer(s): '+num(A.buckets[b])+' secrets'};})));
  var wk=topCounts(A.wk,8);
  h+=panel(6,'Dependent workloads by kind','Distinct workloads that consume at least one secret.',hbars(wk.map(function(w){return {l:w[0],v:w[1],f:{wtype:w[0]},c:'var(--acc)'};})));
  h+='</div>';
  if(A.tel.withStats){
    var t=A.tel,fl=topCounts(t.fail,8);
    h+='<div class="grid">'+panel(12,'Scan reliability &amp; performance'.replace('&amp;','&'),'From scan telemetry (API calls made by this tool; read-only).',
     '<div class="chartrow" style="align-items:flex-start"><div style="min-width:260px">'+kv([['API calls',num(t.calls)],['Retries',num(t.retries)+' ('+pct(t.retries,t.calls,2)+')'],['Failures recorded',num(sum(t.fail))],['Total scan time',secs(A.wallSec)],['Transport',esc(Object.keys(t.transports).join(', ')||'n/a')]])+'</div>'
     +'<div style="flex:1;min-width:260px"><div class="small mut" style="margin-bottom:4px">Failed calls by class</div>'+(fl.length?hbars(fl.map(function(x){return {l:x[0].replace(/_/g,' '),v:x[1],c:x[0]==='forbidden'||x[0]==='server_error'?'var(--bad)':'var(--med)'};})):'<div class="small" style="color:var(--ok)">No failed calls recorded.</div>')+'</div>'
     +(D.clusters.length>1?'<div style="flex:1;min-width:260px"><div class="small mut" style="margin-bottom:4px">Scan duration per cluster</div>'+hbars(D.clusters.map(function(c){return {l:c.name,v:c.duration_s||0,c:'var(--acc)'};}),0,secs)+'</div>':'')
     +'</div>')+'</div>';
  }
  h+='<div class="grid">'+panel(12,'Observations','Generated automatically from this report&#39;s own data; each statement cites the numbers it is based on.'.replace('&#39;',"'"),obsHtml(A),'')+'</div>';
  h+='<div class="panelbox"><div class="phd"><div><h2>Highest-risk secrets</h2><p class="sub">Top 15 by risk level, then number of consumers. Sort any column; open a secret for its dependency tree.</p></div></div>'+tbBox('top')+'</div>';
  h+='<div class="panelbox"><div class="phd"><div><h2>Per-cluster comparison</h2><p class="sub">Counts are from the scan; API gaps are resource reads that failed or were denied.</p></div></div>'+tbBox('clusters')+'</div>';
  $('tab-overview').innerHTML=h;
  tbReg('top',[
    tbCol('Risk',function(s){return RANK[s.risk_level];},function(s){return riskChip(s.risk_level);}),
    tbCol('Cluster',function(s){return s.cluster;}),tbCol('Namespace',function(s){return s.namespace;}),
    tbCol('Secret',function(s){return s.name;},function(s){return '<a class="sec" tabindex="0" data-open="'+esc(cid(s))+'">'+esc(s.name)+'</a>';}),
    tbCol('Type',function(s){return s.type;}),
    tbCol('Consumers',function(s){return s.consumer_count;},null,{n:1}),
    tbCol('Usage',function(s){return s.usage_status;},function(s){return usageChip(s.usage_status);}),
    tbCol('Sync',function(s){return s._sync;},function(s){return syncChip(s._sync);})
  ],function(){return A.real.slice().sort(function(x,y){return RANK[y.risk_level]-RANK[x.risk_level]||y.consumer_count-x.consumer_count||cid(x).localeCompare(cid(y));}).slice(0,15);},{sort:'Risk',dir:-1,file:'highest-risk-secrets',empty:'No secrets discovered.'});
  function k(c,n){var o=c.counts||{};return o[n]==null?'':o[n];}
  function st(c,n){return c.stats?(c.stats[n]||0):'';}
  tbReg('clusters',[
    tbCol('Cluster',function(c){return c.name;}),tbCol('Status',function(c){return c.status;},function(c){return statusChip(c.status);}),
    tbCol('Transport',function(c){return c.transport||'';}),
    tbCol('Namespaces',function(c){return c.namespaces.length;},null,{n:1}),tbCol('Secrets',function(c){return k(c,'secrets');},null,{n:1}),
    tbCol('ExternalSecrets',function(c){return k(c,'externalsecrets');},null,{n:1}),tbCol('Stores',function(c){return k(c,'stores');},null,{n:1}),
    tbCol('Consumers found',function(c){return k(c,'consumers');},null,{n:1}),tbCol('API gaps',function(c){return c.errors.length;},null,{n:1}),
    tbCol('API calls',function(c){return st(c,'calls');},null,{n:1}),tbCol('Retries',function(c){return st(c,'retries');},null,{n:1}),
    tbCol('Duration (s)',function(c){return c.duration_s||0;},function(c){return secs(c.duration_s);},{n:1})
  ],function(){return D.clusters;},{sort:'Cluster',file:'cluster-comparison'});
  tbDraw('top');tbDraw('clusters');
  var ov=$('tab-overview');
  function act(t){
    var go=t.getAttribute('data-go'),f=t.getAttribute('data-f'),c=t.getAttribute('data-card'),o=t.getAttribute('data-open');
    if(go){showTab(go);return true;}
    if(o){openPanel(o);return true;}
    if(f){applyCard(JSON.parse(f));return true;}
    if(c!==null&&t.className.indexOf('click')>=0){var cf=cards[+c].f;if(cf.go)showTab(cf.go);else applyCard(cf);return true;}
    return false;
  }
  ov.onclick=function(e){var t=e.target.closest&&e.target.closest('[data-go],[data-f],[data-card],[data-open]');if(t&&ov.contains(t))act(t);};
  ov.onkeydown=function(e){if(e.key!=='Enter'&&e.key!==' ')return;var t=e.target.closest&&e.target.closest('[data-go],[data-f],[data-card],[data-open]');if(t&&ov.contains(t)){e.preventDefault();act(t);}};
}
function applyCard(f){resetF();for(var k in f){if(f[k]&&k!=='go')F[k]=f[k];}ST.page=1;buildFilters();render();showTab('inventory');window.scrollTo(0,0);}
function kv(pairs){var h='<div class="kv">';pairs.forEach(function(p){h+='<div>'+esc(p[0])+'</div><div>'+p[1]+'</div>';});return h+'</div>';}
