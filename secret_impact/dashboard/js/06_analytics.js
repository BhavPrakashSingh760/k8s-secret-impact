/* ---------- analytics: everything shown on the overview is computed here from the report ---------- */
var RVAR={Critical:'var(--crit)',High:'var(--high)',Medium:'var(--med)',Low:'var(--low)',Unknown:'var(--unk)'};
var BUCKETS=['0','1','2','3-4','5-9','10+'];
function bucketOf(n){return n<=0?'0':n===1?'1':n===2?'2':n<=4?'3-4':n<=9?'5-9':'10+';}
function nsLabel(cluster,ns){return CLUSTERS.length>1?cluster+' / '+ns:ns;}
function analytics(){
  var A={real:[],risk:{},usage:{Used:0,Unused:0,Unknown:0},es:0,esGhost:0,sync:{},ns:{},types:{},wk:{},buckets:{},stale:0,conflicts:0,missingStore:0,
         stores:{total:0,notReady:0,providers:{}},tel:{calls:0,retries:0,fail:{},dur:0,skipped:{},withStats:0,transports:{}}};
  RISKS.forEach(function(r){A.risk[r]=0;});
  BUCKETS.forEach(function(b){A.buckets[b]=0;});
  var fin=Date.parse(D.scan_finished)||Date.now(),seen={};
  S.forEach(function(s){
    if(!s.exists){if(s.external_secret)A.esGhost++;return;}
    A.real.push(s);
    A.risk[s.risk_level]=(A.risk[s.risk_level]||0)+1;
    A.usage[s.usage_status]=(A.usage[s.usage_status]||0)+1;
    A.types[s.type]=(A.types[s.type]||0)+1;
    A.buckets[bucketOf(s.consumer_count)]++;
    var k=s.cluster+'|'+s.namespace,n=A.ns[k];
    if(!n){n=A.ns[k]={cluster:s.cluster,ns:s.namespace,n:0};RISKS.forEach(function(r){n[r]=0;});}
    n.n++;n[s.risk_level]++;
    if(s.external_secret){
      A.es++;A.sync[s.sync_status]=(A.sync[s.sync_status]||0)+1;
      if(s.external_secret.store&&s.external_secret.store.missing)A.missingStore++;
    }
    if(s.externalsecret_conflict&&s.externalsecret_conflict.length)A.conflicts++;
    if(s.last_updated_source==='managedFields'&&s.last_updated&&fin-Date.parse(s.last_updated)>365*864e5)A.stale++;
    s.consumers.forEach(function(c){
      if(!c.is_workload)return;
      var wk=s.cluster+'|'+c.kind+'|'+c.namespace+'|'+c.name;
      if(!seen[wk]){seen[wk]=1;A.wk[c.kind]=(A.wk[c.kind]||0)+1;}
    });
  });
  (D.secret_stores||[]).forEach(function(st){
    A.stores.total++;if(st.ready!=='True')A.stores.notReady++;
    A.stores.providers[st.provider||'unknown']=(A.stores.providers[st.provider||'unknown']||0)+1;
  });
  D.clusters.forEach(function(c){
    A.tel.dur+=c.duration_s||0;
    if(c.transport)A.tel.transports[c.transport]=1;
    if(c.stats){
      A.tel.withStats++;A.tel.calls+=c.stats.calls||0;A.tel.retries+=c.stats.retries||0;
      for(var f in (c.stats.failures||{}))A.tel.fail[f]=(A.tel.fail[f]||0)+c.stats.failures[f];
    }
    for(var t in (c.types_skipped||{}))A.tel.skipped[t]=(A.tel.skipped[t]||0)+1;
  });
  A.wallSec=(Date.parse(D.scan_finished)-Date.parse(D.scan_started))/1000;
  if(!(A.wallSec>=0))A.wallSec=A.tel.dur;
  A.complete=D.clusters.filter(function(c){return c.status==='complete';}).length;
  return A;
}
function topNamespaces(A,limit){
  var a=Object.keys(A.ns).map(function(k){return A.ns[k];}).filter(function(n){return n.Critical||n.High;});
  a.sort(function(x,y){return y.Critical-x.Critical||y.High-x.High||y.n-x.n;});
  return a.slice(0,limit);
}
function topCounts(o,limit){
  var a=Object.keys(o).map(function(k){return [k,o[k]];});
  a.sort(function(x,y){return y[1]-x[1]||String(x[0]).localeCompare(String(y[0]));});
  return a.slice(0,limit);
}
function sum(o){var t=0;for(var k in o)t+=o[k];return t;}
function failList(o){return topCounts(o,20).map(function(p){return p[0].replace(/_/g,' ')+' '+num(p[1]);}).join(', ');}

/* ---------- observations (rule-based, deterministic; each states the numbers it is based on) ---------- */
function observations(A){
  var O=[],real=A.real.length;
  function add(sev,title,detail,f,link){O.push({sev:sev,title:title,detail:detail,f:f||null,link:link||''});}
  if(D.interrupted)add('crit','Scan was interrupted'+(D.interrupt_signal?' ('+D.interrupt_signal+')':''),'This report is partial. Secrets, consumers and risk levels for resources that were not reached are missing, so treat all figures as lower bounds and re-run before acting.');
  if(SUM.clusters_failed)add('crit',plural(SUM.clusters_failed,'cluster')+' could not be scanned','Nothing from these clusters is included in the totals. Details are on the Scan details tab.',{go:'scan'},'Open scan details');
  if(SUM.clusters_partial)add('warn',plural(SUM.clusters_partial,'cluster')+' scanned only partially','Some resource types could not be read; consumers in them are not shown, so risk may be understated and "unused" results may be wrong.',{go:'scan'},'Open scan details');
  if(SUM.api_errors)add('warn',plural(SUM.api_errors,'API read')+' failed or were denied','Dependencies held in those resources are not visible to this report. See "Clusters & API gaps".',{go:'scan'},'Open scan details');
  var c=A.risk.Critical;
  if(c){
    var tn=topNamespaces(A,1)[0];
    add('crit',plural(c,'secret')+' rated Critical ('+pct(c,real)+' of all)','Critical means wide blast radius, e.g. five or more active workloads, several namespaces, or a ClusterSecretStore credential.'+(tn&&tn.Critical?' Highest count: '+nsLabel(tn.cluster,tn.ns)+' ('+num(tn.Critical)+').':''),{risk:'Critical'},'Show Critical secrets');
  }
  var top=topNamespaces(A,1)[0],ch=A.risk.Critical+A.risk.High;
  if(top&&ch>0&&Object.keys(A.ns).length>1){
    var share=(top.Critical+top.High)/ch;
    if(share>=0.25)add('info','Risk is concentrated in '+nsLabel(top.cluster,top.ns),pct(top.Critical+top.High,ch,0)+' of all Critical and High secrets ('+num(top.Critical+top.High)+' of '+num(ch)+') sit in this one namespace.',{cluster:top.cluster,ns:top.ns},'Show namespace');
  }
  var bad=0,badTxt=[];
  ['Error','Unknown','Missing secret'].forEach(function(k){if(A.sync[k]){bad+=A.sync[k];badTxt.push(num(A.sync[k])+' '+k.toLowerCase());}});
  if(bad)add(A.sync.Error||A.sync['Missing secret']?'crit':'warn',plural(bad,'ExternalSecret-managed secret')+' not healthy',badTxt.join(', ')+'. Rotation from the external store may not be working for these; check the ExternalSecret conditions.',{sync:'bad'},'Show unhealthy');
  if(A.stores.notReady)add('warn',plural(A.stores.notReady,'secret store')+' not Ready','Of '+num(A.stores.total)+' SecretStores / ClusterSecretStores, '+num(A.stores.notReady)+' do not report Ready=True. Dependent ExternalSecrets cannot refresh.');
  if(A.missingStore)add('warn',plural(A.missingStore,'secret')+' reference a store that was not found','The ExternalSecret points at a SecretStore or ClusterSecretStore that is not in the scanned scope.',{sync:'any-es'},'Show ExternalSecret-managed');
  if(A.conflicts)add('warn',plural(A.conflicts,'secret')+' targeted by more than one ExternalSecret','Competing ExternalSecrets can overwrite each other. The detail view lists them.',{sync:'any-es'},'Show ExternalSecret-managed');
  if(SUM.missing_references){
    var act=(D.missing_references||[]).filter(function(m){return m.active&&!m.optional;}).length;
    add(act?'warn':'info',plural(SUM.missing_references,'dangling reference'),'Workloads reference secrets that do not exist.'+(act?' '+num(act)+' of them are from active, non-optional consumers and may be failing to start.':' None are from active, non-optional consumers.'),{go:'scan'},'Open list');
  }
  if(real&&A.risk.Unknown/real>=0.25)add('warn',pct(A.risk.Unknown,real)+' of secrets have Unknown risk',num(A.risk.Unknown)+' secrets have no discovered consumer or the namespace had coverage gaps. Unknown is never treated as safe: use, rotation or deletion cannot be assessed from cluster state alone.',{risk:'Unknown'},'Show Unknown');
  if(SUM.unused_secrets)add('info',plural(SUM.unused_secrets,'secret')+' appear unused','No consumer was found in the scanned resources. This is not proof they can be deleted: runtime API reads and out-of-cluster use are invisible to this scan.',{usage:'Unused'},'Show unused');
  if(A.stale)add('info',plural(A.stale,'secret')+' not updated for over a year','Based on managedFields timestamps relative to the scan time. Long-lived credentials are candidates for a rotation review.');
  var t=A.tel;
  if(t.calls){
    var rate=t.retries/t.calls,thr=(t.fail.throttled||0),tmo=(t.fail.timeout||0),srv=(t.fail.server_error||0)+(t.fail.connection||0);
    if(t.retries>0&&(rate>=0.02||thr||tmo||srv))add('warn',num(t.retries)+' retried API calls ('+pct(t.retries,t.calls)+' of '+num(t.calls)+')','Failures by class: '+(failList(t.fail)||'none')+'. A high retry rate points to API-server load, throttling or network instability during the scan.');
    else if(t.retries>0)add('info',num(t.retries)+' retried API call'+(t.retries===1?'':'s'),'Retry rate is '+pct(t.retries,t.calls,2)+' of '+num(t.calls)+' calls; all transient failures were retried successfully or recorded as gaps.');
  }
  var sk=Object.keys(t.skipped);
  if(sk.length)add('info',plural(sk.length,'resource type')+' skipped','Not served by the cluster, so no data exists for them: '+sk.slice(0,6).join(', ')+(sk.length>6?' and '+(sk.length-6)+' more':'')+'.');
  if(D.diff){
    var d=D.diff;
    if(d.risk_increased.length)add('crit',plural(d.risk_increased.length,'secret')+' increased in risk since the previous scan','Added '+num(d.added.length)+', removed '+num(d.removed.length)+', changed '+num(d.changed.length)+'.',{go:'scan'},'Open changes');
    else add('info','Changes since previous scan','Added '+num(d.added.length)+', removed '+num(d.removed.length)+', changed '+num(d.changed.length)+'; no secret increased in risk.',{go:'scan'},'Open changes');
  }
  if(!D.interrupted&&!SUM.clusters_failed&&!SUM.clusters_partial&&!SUM.api_errors)add('good','Scan coverage is complete',(SUM.clusters_total===1?'The cluster was':'All '+plural(SUM.clusters_total,'cluster')+' were')+' scanned without API gaps.');
  if(!A.risk.Critical&&real)add('good','No Critical-risk secrets found','Based on the documented rules in the Scan details tab.');
  var ord={crit:0,warn:1,info:2,good:3};
  O.forEach(function(o,i){o._i=i;});
  O.sort(function(a,b){return ord[a.sev]-ord[b.sev]||a._i-b._i;});
  return O;
}
